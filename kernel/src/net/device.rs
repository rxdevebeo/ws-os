//! Адаптер сетевой карты ([`Nic`]) для smoltcp без ожидания устройства.
//!
//! Отправка из `VirtIONet::send` (virtio-net) синхронная: она ждёт, пока
//! устройство заберёт кадр. Если сеть хоста не принимает данные (медленный клиент за NAT), устройство
//! придерживает очередь отправки, и всё ядро стоит. Поэтому адаптер работает с
//! `VirtIONetRaw`: кадр ставится в очередь, завершённые отправки забираются при
//! следующем опросе, а если свободных буферов нет, smoltcp просто не получает
//! токен отправки и повторит позже.
//!
//! Здесь же петля: кадр на свой MAC (smoltcp адресует так пакеты на свои
//! адреса — 127.0.0.1 и адрес интерфейса, правка в vendor/README.md) не уходит
//! в устройство, а встаёт в очередь приёма. Кадры извне с адресами 127.0.0.0/8
//! и `::1` отбрасываются: петля доступна только самому ядру.

use wsos_web::loopq::{LoopQueue, Pushed};
use wsos_web::txring::TxRing;
use super::QUEUE_SIZE;
use super::nic::{Nic, RxChecksum, TxOffload};
use crate::metrics;
use crate::sync::IrqMutex;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::net::{IpAddr, Ipv6Addr};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, PacketMeta, RxToken, TxToken};
use smoltcp::time::Instant;
use smoltcp::wire::{IpAddress, IpProtocol, checksum};

/// Заголовок Ethernet: кадр без FCS — MTU карты и он.
const ETH_HEADER: usize = 14;
/// Буфер обычного кадра: место карты (заголовок virtio-net, до 12 байт) и
/// кадр 1514 байт. Под крупный MTU (ENA, 9001) буфер больше, кратно 1 КиБ.
const BUFFER_LEN: usize = 2048;

/// Буфер под кадр с MTU `mtu` и место карты перед ним.
fn buffer_len(mtu: usize) -> usize {
    (MAX_HEADROOM + ETH_HEADER + mtu)
        .next_multiple_of(1024)
        .max(BUFFER_LEN)
}

type Buffer = Box<[u8]>;

/// Разгрузка отправки (по умолчанию; `WSOS_NET_TSO=0` при сборке — без неё): контрольные суммы TCP
/// считает устройство, а TCP отдаёт ему сегменты до [`TSO_FRAME`] байт, и
/// устройство (хост) режет их по MSS. Ответ 64 КиБ — 2 дескриптора вместо
/// 45 (этап 11а: кольцо отправки полное при простое CPU 70%). Включается,
/// только если устройство предлагает `CSUM` и `HOST_TSO4`.
pub const TSO: bool = match option_env!("WSOS_NET_TSO") {
    Some(s) => crate::smp::parse_u64(s) != 0,
    None => true,
};
/// Приём сегментов TCP, склеенных устройством (хостом) в кадр до 64 КиБ,
/// который занимает несколько буферов; `WSOS_NET_MERGE=0` при сборке — без
/// этого (A/B на стенде). Загрузка на сервер упирается в CPU 0 и в кольцо
/// приёма: 256 кадров по 1500 байт клиенты присылают быстрее, чем за 1 мс.
pub const MERGE: bool = match option_env!("WSOS_NET_MERGE") {
    Some(s) => crate::smp::parse_u64(s) != 0,
    None => true,
};
/// Наибольший склеенный кадр: заголовки Ethernet и IPv6 (длина в нём — без
/// него самого) и 65535 байт.
const MERGED_FRAME: usize = ETH_HEADER + 40 + 65535;
/// Наибольший кадр для разрезания устройством (с заголовком Ethernet). Хост
/// обрабатывает каждый кадр отдельно, поэтому с большими крупные ответы
/// быстрее — но не с 64 КиБ: на Hetzner они почти вдвое медленнее.
/// `WSOS_TSO_KIB=N` при сборке — `N` КиБ, до 64.
/// Вместе с местом карты — целое число ячеек.
pub(super) const TSO_FRAME: usize = match option_env!("WSOS_TSO_KIB") {
    Some(s) => crate::smp::parse_u64(s) as usize * 1024,
    None => 48 * 1024,
} - MAX_HEADROOM;
/// Ячейка памяти под кадры отправки с разгрузкой: кадр занимает их подряд,
/// сколько нужно ([`TxRing`]).
const TSO_CELL: usize = 16 * 1024;
/// Место карты перед кадром в буфере отправки — не больше этого.
const MAX_HEADROOM: usize = 16;

struct State {
    nic: Nic,
    /// Частная сеть карты (`links`); `None` — основная.
    link: Option<usize>,
    /// Карта не работает дольше секунды ([`card_down`]).
    down: bool,
    /// Буферы приёма; пока кадр обрабатывается, его буфер у токена приёма.
    rx: Vec<Option<Buffer>>,
    /// Карта принимает в свою память, и кадр оттуда копируется
    /// ([`Nic::rx_copies`]): буфер один на все кадры и не уходит из кэша
    /// процессора, сколько бы ячеек ни было в кольце. `rx` тогда пуст.
    rx_copy: Option<Buffer>,
    /// Сюда собирается кадр из нескольких буферов; пока он обрабатывается,
    /// память у токена приёма. `None` и без склейки ([`MERGE`]).
    merged: Option<Buffer>,
    /// Память кадров отправки: [`QUEUE_SIZE`] ячеек по `tx_cell` байт —
    /// кадр с MTU карты, с разгрузкой — [`TSO_CELL`].
    tx: Box<[u8]>,
    tx_cell: usize,
    /// Номер кадра — его первая ячейка.
    tx_cells: TxRing,
    /// Ячеек на самый большой кадр.
    tx_most: usize,
    /// Согласованная разгрузка: контрольные суммы TCP, разрезание TCPv4.
    offload: (bool, bool),
    /// Карта досчитывает контрольные суммы TCP и для IPv6.
    offload6: bool,
    /// Карта режет и TCP по IPv6.
    segments_v6: bool,
    /// Место карты перед кадром в буфере отправки.
    headroom: usize,
    /// Память кадра, для которого не нашлось ячейки.
    scratch: Box<[u8]>,
    mac: [u8; 6],
    /// Наибольший кадр (с заголовком Ethernet): MTU карты.
    max_frame: usize,
    /// Кадры петли, ждущие приёма.
    looped: LoopQueue,
    /// Сколько кадров ещё можно принять в этом опросе (С11, этап 18): поток
    /// быстрее обработки не держит исполнитель, таймеры и SSH под одним
    /// опросом. Остаток ждёт в кольце; `has_input` зовёт опрос снова.
    budget: u32,
    /// Сколько из них — кадров петли.
    loop_budget: u32,
}

/// Кадров за один вызов `iface.poll`.
const RX_BUDGET: u32 = 64;
/// Из них кадров петли, не больше: они идут первыми, и программы, занятые
/// друг другом, не оставили бы карте ничего.
const LOOP_BUDGET: u32 = RX_BUDGET / 4 * 3;

/// Кадр на свой MAC `mac` — в очередь петли. `true`, если кадр забран.
fn loop_back(mac: &[u8; 6], looped: &mut LoopQueue, frame: &[u8]) -> bool {
    if frame.len() < 6 || frame[..6] != *mac {
        return false;
    }
    match looped.push(frame) {
        Pushed::Queued => metrics::LOOP_FRAMES.inc(),
        Pushed::UdpFull => metrics::LOOP_UDP_DROPPED.inc(),
        Pushed::Full => metrics::TX_DROPPED.inc(),
    }
    true
}

impl State {
    /// Отдаёт устройству буфер приёма `index`.
    fn arm_rx(&mut self, index: usize) {
        let buffer = self.rx[index].as_deref_mut().unwrap_or_default();
        // SAFETY: буфер не используется до завершения приёма: он остаётся в
        // rx[index], а индекс вернёт только rx_next.
        unsafe { self.nic.rx_post(index, buffer) };
    }

    /// Буфер кадра, который карта приняла в ячейку `index`.
    fn rx_buffer(&mut self, index: usize) -> Buffer {
        let buffer = if self.nic.rx_copies() {
            self.rx_copy.take()
        } else {
            self.rx[index].take()
        };
        buffer.expect("RX buffer is in use")
    }

    /// Возвращает на место память обработанного кадра: буфер устройства
    /// `index` или память склеенного кадра.
    fn take_back(&mut self, index: Option<usize>, buffer: Buffer) {
        match index {
            Some(index) => {
                if self.nic.rx_copies() {
                    self.rx_copy = Some(buffer);
                } else {
                    self.rx[index] = Some(buffer);
                }
                self.arm_rx(index);
            }
            None => self.merged = Some(buffer),
        }
    }

    /// Собирает кадр, начало которого — `first`, ещё из `parts - 1` буферов в
    /// `out`: длина кадра. Буферы возвращаются карте. `None` — кадр негодный.
    fn merge(&mut self, first: &[u8], parts: usize, out: &mut [u8]) -> Option<usize> {
        // Кадр не занимает больше буферов, чем их в кольце: число назвало
        // устройство, и цикл по нему держал бы CPU 0.
        if parts > self.rx.len() {
            self.nic.rx_incomplete();
            return None;
        }
        let mut at = first.len();
        let mut fits = at <= out.len();
        if fits {
            out[..at].copy_from_slice(first);
        }
        for _ in 1..parts {
            let Some(index) = self.nic.rx_next() else {
                self.nic.rx_incomplete();
                return None;
            };
            self.budget = self.budget.saturating_sub(1);
            let mut buffer = self.rx_buffer(index);
            // SAFETY: тот же буфер, что был передан в rx_post с этим индексом.
            let len = unsafe { self.nic.rx_finish_part(&mut buffer) };
            let room = len.and_then(|len| out.get_mut(at..at + len).map(|o| (o, len)));
            // Не поместилось — остальные буферы кадра всё равно снять.
            fits &= room.is_some();
            if let Some((room, len)) = room {
                room.copy_from_slice(&buffer[..len]);
                at += len;
            }
            self.take_back(Some(index), buffer);
        }
        fits.then_some(at)
    }

    /// Забирает завершённые отправки и освобождает их буферы.
    fn reap_tx(&mut self) {
        while let Some(index) = self.nic.tx_next() {
            // SAFETY: тот же буфер, что был передан в tx_post с этим индексом.
            let buffer = &self.tx[index * self.tx_cell..];
            if unsafe { self.nic.tx_finish(index, buffer) } {
                self.tx_cells.give(index);
            }
        }
    }

    /// Кадр отправки `index` длиной `len` вместе с местом карты.
    fn tx_frame(&mut self, index: usize, len: usize) -> &mut [u8] {
        let at = index * self.tx_cell;
        &mut self.tx[at..at + len]
    }
}

pub struct NetDevice {
    /// Токены приёма и отправки живут одновременно и оба обращаются к устройству.
    state: RefCell<State>,
}

impl NetDevice {
    /// Карта сети `link` (`None` — основная); `mtu` — MTU сети, если он
    /// меньше MTU карты.
    // Размер карты зависит от собранных драйверов: с одними она велика для стека.
    #[allow(clippy::boxed_local)]
    pub fn new(nic: Box<Nic>, link: Option<usize>, mtu: Option<u16>) -> Self {
        let max_frame = ETH_HEADER + mtu.map_or(nic.mtu(), |m| nic.mtu().min(m.into()));
        let rx_len = buffer_len(nic.mtu());
        let buffer = || alloc::vec![0u8; rx_len].into_boxed_slice();
        let mac = nic.mac();
        let offload = nic.offload();
        let offload6 = nic.offload6();
        let segments_v6 = nic.segments_v6();
        let headroom = nic.tx_headroom();
        assert!(headroom <= MAX_HEADROOM, "NIC TX headroom too large");
        let (tx_cell, tx_most) = if offload.1 {
            let cell = TSO_CELL.max(rx_len);
            (cell, (MAX_HEADROOM + TSO_FRAME).div_ceil(cell))
        } else {
            (rx_len, 1)
        };
        let merged = nic
            .rx_merges()
            .then(|| alloc::vec![0u8; MERGED_FRAME].into_boxed_slice());
        let rx_count = nic.rx_count();
        let copies = nic.rx_copies();
        let mut state = State {
            nic: *nic,
            merged,
            link,
            down: false,
            mac,
            max_frame,
            looped: LoopQueue::default(),
            budget: RX_BUDGET,
            loop_budget: LOOP_BUDGET,
            rx: (0..rx_count).map(|_| (!copies).then(buffer)).collect(),
            rx_copy: copies.then(buffer),
            tx: alloc::vec![0u8; QUEUE_SIZE * tx_cell].into_boxed_slice(),
            tx_cell,
            tx_cells: TxRing::new(QUEUE_SIZE),
            tx_most,
            offload,
            offload6,
            segments_v6,
            headroom,
            scratch: alloc::vec![0u8; tx_most * tx_cell].into_boxed_slice(),
        };
        for index in 0..rx_count {
            state.arm_rx(index);
        }
        Self {
            state: RefCell::new(state),
        }
    }

    /// Сервер времени облака ([`Nic::cloud_ntp`]).
    pub fn cloud_ntp(&self) -> Option<[u8; 4]> {
        self.state.borrow().nic.cloud_ntp()
    }

    pub fn link_up(&self) -> bool {
        self.state.borrow().nic.link_up()
    }

    /// Новый опрос интерфейса: бюджет кадров полный.
    pub fn begin_poll(&self) {
        let mut s = self.state.borrow_mut();
        (s.budget, s.loop_budget) = (RX_BUDGET, LOOP_BUDGET);
    }

    /// Опрос принял столько кадров, сколько можно за раз, — считая и те, что
    /// отбросил фильтр.
    pub fn exhausted(&self) -> bool {
        self.state.borrow().budget == 0
    }

    /// Конец опроса сети: устройство узнаёт о поставленных кадрах и буферах
    /// (ENA — один звонок на очередь за опрос).
    pub fn end_poll(&self) {
        let mut s = self.state.borrow_mut();
        s.nic.flush();
        // Сброс, который кончился за доли секунды, — не отказ.
        let since = s
            .nic
            .down_since()
            .filter(|at| crate::time::uptime_us().saturating_sub(*at) >= 1_000_000);
        if since.is_some() || s.down {
            s.down = since.is_some();
            card_down(s.link, since);
        }
    }

    /// Есть входящие кадры (петля или устройство): опрос что-то найдёт.
    pub fn has_input(&self) -> bool {
        let s = self.state.borrow();
        !s.looped.is_empty() || s.nic.rx_ready()
    }

    /// [`Nic::wakes`].
    pub fn wakes(&self) -> bool {
        self.state.borrow().nic.wakes()
    }

    /// [`Nic::arm_wakeup`].
    pub fn arm_wakeup(&self, tx: bool) {
        self.state.borrow_mut().nic.arm_wakeup(tx);
    }

    /// [`Nic::disarm_wakeup`].
    pub fn disarm_wakeup(&self) {
        self.state.borrow_mut().nic.disarm_wakeup();
    }

    /// Устройство вернуло отправленные кадры: дескрипторы можно забрать.
    pub fn has_tx_done(&self) -> bool {
        self.state
            .try_borrow_mut()
            .is_ok_and(|mut s| s.nic.tx_done_ready())
    }

    /// В очереди петли есть кадры: сеть надо опросить снова.
    pub fn has_looped(&self) -> bool {
        !self.state.borrow().looped.is_empty()
    }
}

/// Кадр извне, какого снаружи не бывает: с адресом петли (127.0.0.0/8,
/// `::1`) в IPv4, ARP или IPv6 либо со своим адресом в источнике (С12) —
/// свои адреса ядро считает доверенными, то есть такой кадр шёл бы мимо
/// лимитов и белых списков. Короткие кадры разберёт и отбросит smoltcp.
fn is_martian(frame: &[u8]) -> bool {
    let v4 = |at: usize| {
        frame
            .get(at..at + 4)
            .and_then(|a| <[u8; 4]>::try_from(a).ok())
            .map(IpAddr::from)
    };
    let v6 = |at: usize| {
        frame
            .get(at..at + 16)
            .and_then(|a| <[u8; 16]>::try_from(a).ok())
            .map(Ipv6Addr::from)
    };
    let loopback = |a: Option<IpAddr>| a.is_some_and(|a| a.is_loopback());
    let own = |a: Option<IpAddr>| a.is_some_and(super::own::is_own);
    match frame.get(12..14) {
        // `is_own` включает петлю.
        // Без адреса источника (0.0.0.0) или с групповым ответить некому:
        // эхо-ответ на 0.0.0.0 ронял ядро.
        Some([0x08, 0x00]) => {
            let src = v4(14 + 12);
            let nobody = |a: IpAddr| match a {
                IpAddr::V4(a) => a.is_unspecified() || a.is_multicast() || a.is_broadcast(),
                IpAddr::V6(_) => false,
            };
            own(src) || src.is_some_and(nobody) || loopback(v4(14 + 16))
        }
        Some([0x08, 0x06]) => own(v4(14 + 14)) || loopback(v4(14 + 24)),
        Some([0x86, 0xDD]) => {
            let (Some(src), Some(dst)) = (v6(14 + 8), v6(14 + 24)) else {
                return false;
            };
            // `::` в источнике — проверка адреса соседом (DAD). Остальные
            // ::/96 и ::ffff:0:0/96 — адреса IPv4 в записи IPv6: в сети их
            // нет, а списки и лимиты приняли бы их за клиента IPv4.
            // `dst.to_ipv4()` ловит и `::1` (core считает его `0.0.0.1`), но
            // петля — отдельно и явно: защита не должна держаться на этой
            // особенности (аудит 2026-12-14, п. 1.1).
            src.is_multicast()
                || (src.to_ipv4().is_some() && !src.is_unspecified())
                || dst.is_loopback()
                || dst.to_ipv4().is_some()
                || own(Some(src.into()))
        }
        _ => false,
    }
}

impl Device for NetDevice {
    type RxToken<'a> = NetRxToken<'a>;
    type TxToken<'a> = NetTxToken<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let state = self.state.get_mut();
        state.reap_tx();
        if state.budget == 0 {
            return None;
        }
        // Кадр — одна единица бюджета (С11): петля здесь, устройство — в
        // цикле ниже (там же отброшенные фильтром). Раньше кадр устройства
        // списывал две, и за опрос принималось 32 кадра, а не 64.
        if state.loop_budget > 0
            && let Some(frame) = state.looped.pop()
        {
            state.budget -= 1;
            state.loop_budget -= 1;
            return Some((
                NetRxToken {
                    state: &self.state,
                    frame: Frame::Looped(frame),
                },
                NetTxToken {
                    state: &self.state,
                    mss: None,
                },
            ));
        }
        loop {
            if state.budget == 0 {
                return None;
            }
            let index = state.nic.rx_next()?;
            state.budget -= 1;
            let mut buffer = state.rx_buffer(index);
            // SAFETY: тот же буфер, что был передан в rx_post с этим индексом.
            let (header, len) = unsafe { state.nic.rx_finish(index, &mut buffer[..]) };
            // Границы — со слов карты: кадр за краем буфера отбрасывается, а
            // не роняет ядро срезом. Свои драйверы проверяют длину раньше.
            if header.checked_add(len).is_none_or(|end| end > buffer.len()) {
                metrics::RX_BAD_LENGTH.inc();
                state.take_back(Some(index), buffer);
                continue;
            }
            // Пустой кадр — завершение с ошибкой, карта его уже посчитала.
            // Заголовок буфера не записан: число частей в нём — от прошлого
            // кадра, и склейка забрала бы чужие.
            if len == 0 {
                state.take_back(Some(index), buffer);
                continue;
            }
            let verdict = state.nic.rx_checksum(&buffer);
            let parts = state.nic.rx_parts(&buffer);
            let (mut index, mut header, mut len) = (Some(index), header, len);
            if parts > 1 {
                let mut out = state.merged.take().expect("merged frame is in use");
                let total = state.merge(&buffer[header..header + len], parts, &mut out);
                let first = index.take().expect("index of the first buffer");
                state.take_back(Some(first), buffer);
                let Some(total) = total else {
                    metrics::RX_BAD_LENGTH.inc();
                    state.merged = Some(out);
                    continue;
                };
                metrics::RX_MERGED.inc();
                (buffer, header, len) = (out, 0, total);
            }
            let tcp_ok = checksum_verdict(&mut buffer[header..header + len], verdict);
            // До проверок: видно и то, что ядро отбросит.
            super::capture::frame(&buffer[header..header + len]);
            let frame = &buffer[header..header + len];
            if is_martian(frame) || !super::links::admits(state.link, frame) {
                metrics::RX_MARTIAN.inc();
                state.take_back(index, buffer);
                continue;
            }
            // Белые списки и решения по адресам (этап 5): до smoltcp, закрытый
            // порт не отвечает ни SYN-ACK, ни RST.
            if super::filter::drop_inbound(&buffer[header..header + len]) {
                state.take_back(index, buffer);
                continue;
            }
            return Some((
                NetRxToken {
                    state: &self.state,
                    frame: Frame::Device {
                        index,
                        buffer,
                        start: header,
                        len,
                        tcp_ok,
                    },
                },
                NetTxToken {
                    state: &self.state,
                    mss: None,
                },
            ));
        }
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        let state = self.state.get_mut();
        state.reap_tx();
        if !state.tx_cells.fits(state.tx_most) || !state.nic.can_send() {
            metrics::TX_RING_FULL.inc();
            return None;
        }
        // Очередь петли полна — сокеты ждут, пока её примут (`net::poll`, следующий
        // круг), а не теряют кадр: повтор TCP — не раньше 200 мс, и ждал бы
        // его не тот, кто очередь заполнил.
        if state.looped.is_full() {
            metrics::LOOP_FULL.inc();
            return None;
        }
        Some(NetTxToken {
            state: &self.state,
            mss: None,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        let state = self.state.borrow();
        caps.max_transmission_unit = state.max_frame;
        let (csum, tso) = state.offload;
        if csum {
            caps.checksum.tcp = Checksum::Rx;
        }
        if tso {
            caps.segmentation.tcpv4 = core::num::NonZeroUsize::new(TSO_FRAME);
            if state.segments_v6 {
                caps.segmentation.tcpv6 = core::num::NonZeroUsize::new(TSO_FRAME);
            }
        }
        caps
    }
}

pub struct NetRxToken<'a> {
    state: &'a RefCell<State>,
    frame: Frame,
}

enum Frame {
    /// Буфер приёма устройства: после обработки возвращается устройству.
    /// Без `index` — склеенный кадр в памяти [`State::merged`].
    Device {
        index: Option<usize>,
        buffer: Buffer,
        start: usize,
        len: usize,
        /// Контрольную сумму TCP проверила карта.
        tcp_ok: bool,
    },
    /// Кадр петли.
    Looped(Vec<u8>),
}

impl RxToken for NetRxToken<'_> {
    fn meta(&self) -> PacketMeta {
        let mut meta = PacketMeta::default();
        meta.tcp_checksum_verified = matches!(self.frame, Frame::Device { tcp_ok: true, .. });
        meta
    }

    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        // Обработчик кадра может отправить ответ через токен отправки, поэтому
        // состояние на время его работы не заимствуется: буфер принадлежит токену.
        match self.frame {
            Frame::Looped(frame) => f(&frame),
            Frame::Device {
                index,
                buffer,
                start,
                len,
                ..
            } => {
                let result = f(&buffer[start..start + len]);
                metrics::RX_FRAMES.inc();
                let mut state = self.state.borrow_mut();
                state.take_back(index, buffer);
                result
            }
        }
    }
}

pub struct NetTxToken<'a> {
    state: &'a RefCell<State>,
    /// Размер сегмента для разрезания устройством (`PacketMeta`).
    mss: Option<u16>,
}

/// Кадр TCP по IPv4 или IPv6, собранный smoltcp (без заголовков расширений):
/// смещения заголовка TCP и данных, адреса.
fn tcp_frame(frame: &[u8]) -> Option<(usize, usize, IpAddress, IpAddress)> {
    let v6 = match frame.get(12..14)? {
        [0x08, 0x00] => false,
        [0x86, 0xDD] => true,
        _ => return None,
    };
    let ip = frame.get(14..)?;
    let (l4, src, dst) = if v6 {
        if ip.len() < 40 || ip[0] >> 4 != 6 || ip[6] != 6 {
            return None;
        }
        let at = |at: usize| {
            <[u8; 16]>::try_from(&ip[at..at + 16])
                .ok()
                .map(|a| IpAddress::from(IpAddr::from(a)))
        };
        (14 + 40, at(8)?, at(24)?)
    } else {
        if ip.len() < 20 || ip[0] >> 4 != 4 || ip[0] & 0xf < 5 || ip[9] != 6 {
            return None;
        }
        let at = |at: usize| {
            <[u8; 4]>::try_from(&ip[at..at + 4])
                .ok()
                .map(|a| IpAddress::from(IpAddr::from(a)))
        };
        (14 + usize::from(ip[0] & 0xf) * 4, at(12)?, at(16)?)
    };
    let data = l4 + usize::from(*frame.get(l4 + 12)? >> 4) * 4;
    (data >= l4 + 20 && data <= frame.len()).then_some((l4, data, src, dst))
}

/// Конец пакета IP в кадре: за ним — добивка Ethernet до 60 байт.
fn packet_end(frame: &[u8]) -> usize {
    let word = |at: usize| Some(usize::from(u16::from_be_bytes([*frame.get(at)?, *frame.get(at + 1)?])));
    let end = match frame.get(12..14) {
        Some([0x08, 0x00]) => word(16).map(|len| ETH_HEADER + len),
        Some([0x86, 0xDD]) => word(18).map(|len| ETH_HEADER + 40 + len),
        _ => None,
    };
    end.unwrap_or(frame.len()).min(frame.len())
}

/// Вывод карты о контрольной сумме принятого кадра: `true` — стеку не нужно
/// проверять сумму TCP. Так только у обычного сегмента TCP: у фрагмента и
/// кадра с заголовками расширений сумму проверяет стек. Недосчитанную сумму
/// другого кадра (UDP от хоста гипервизора) досчитывает здесь: стек принял
/// бы её за ошибку.
fn checksum_verdict(frame: &mut [u8], verdict: RxChecksum) -> bool {
    let plain_tcp = |frame: &[u8]| {
        let (l4, ..) = tcp_frame(frame)?;
        let fragment = frame[12..14] == [0x08, 0x00] && (frame[20] & 0x3f != 0 || frame[21] != 0);
        (!fragment).then_some(l4)
    };
    let ok = match verdict {
        RxChecksum::Unknown => false,
        RxChecksum::TcpOk => plain_tcp(frame).is_some(),
        #[cfg(feature = "drv-virtio-net")]
        RxChecksum::Partial { start, offset } => {
            let tcp = offset == 16 && plain_tcp(frame) == Some(start);
            let end = packet_end(frame);
            if !tcp && start + offset + 2 <= end {
                let sum = match !checksum::data(&frame[start..end]) {
                    // 0 в UDP — «суммы нет».
                    0 => 0xffff,
                    sum => sum,
                };
                frame[start + offset..start + offset + 2].copy_from_slice(&sum.to_be_bytes());
            }
            tcp
        }
    };
    if ok {
        metrics::RX_CSUM_DEVICE.inc();
    }
    ok
}

/// Полная контрольная сумма TCP: устройство её не посчитает (кадр петли,
/// IPv6 у карты без такой разгрузки).
fn fill_tcp_checksum(frame: &mut [u8]) {
    let Some((l4, _, src, dst)) = tcp_frame(frame) else {
        return;
    };
    let seg = &mut frame[l4..];
    seg[16..18].fill(0);
    let sum = !checksum::combine(&[
        checksum::pseudo_header(&src, &dst, IpProtocol::Tcp, seg.len() as u32),
        checksum::data(seg),
    ]);
    seg[16..18].copy_from_slice(&sum.to_be_bytes());
}

/// Кадр TCP при разгрузке: частичная сумма (псевдозаголовок) в поле
/// контрольной суммы, устройство досчитает; с `mss` — разрежет на сегменты.
/// Без `v6` карта не умеет этого для IPv6: сумма считается здесь целиком.
/// `None` — разгрузки нет.
fn partial_checksum(frame: &mut [u8], mss: Option<u16>, v6: bool) -> Option<TxOffload> {
    let (l4, payload, src, dst) = tcp_frame(frame)?;
    let is_v6 = matches!(src, IpAddress::Ipv6(_));
    if is_v6 && !v6 {
        fill_tcp_checksum(frame);
        return None;
    }
    let tcp_len = (frame.len() - l4) as u32;
    let partial = checksum::pseudo_header(&src, &dst, IpProtocol::Tcp, tcp_len);
    frame[l4 + 16..l4 + 18].copy_from_slice(&partial.to_be_bytes());
    Some(TxOffload {
        l4,
        payload,
        mss,
        v6: is_v6,
    })
}

impl TxToken for NetTxToken<'_> {
    fn set_meta(&mut self, meta: PacketMeta) {
        self.mss = meta.segmentation_offload_size.map(|n| n.get());
    }

    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut state = self.state.borrow_mut();
        // Токен отправки к ответу на принятый кадр выдаётся без проверки места:
        // сначала забрать отправленное устройством, и только если буфера всё
        // равно нет, кадр собирается во временном буфере: петле он нужен, а в
        // устройство не уходит (TCP повторит — у smoltcp не раньше чем через 1 с).
        let total = state.headroom + len;
        let cells = total.div_ceil(state.tx_cell);
        if !state.tx_cells.fits(cells) {
            state.reap_tx();
        }
        let Some(index) = state.tx_cells.take(cells) else {
            let mut scratch = core::mem::take(&mut state.scratch);
            let result = f(&mut scratch[..len]);
            let state = &mut *state;
            if state.offload.0 {
                fill_tcp_checksum(&mut scratch[..len]);
            }
            if !loop_back(&state.mac, &mut state.looped, &scratch[..len]) {
                metrics::TX_DROPPED.inc();
            }
            state.scratch = scratch;
            return result;
        };
        let state = &mut *state;
        let header = state.headroom;
        let mac = state.mac;
        let offloads = (state.offload, state.offload6);
        let frame = &mut state.tx_frame(index, total)[header..];
        let result = f(frame);
        let mut offload = None;
        let ((csum, tso), v6) = offloads;
        if csum {
            if frame.len() >= 6 && frame[..6] == mac {
                fill_tcp_checksum(frame);
            } else {
                if super::capture::active() {
                    // В файл — с полной суммой; ниже её заменит частичная.
                    fill_tcp_checksum(frame);
                    super::capture::frame(frame);
                }
                offload = partial_checksum(frame, self.mss.filter(|_| tso), v6);
            }
        }
        let at = index * state.tx_cell;
        let buffer = &mut state.tx[at..at + total];
        if loop_back(&mac, &mut state.looped, &buffer[header..]) {
            state.tx_cells.give(index);
            return result;
        }
        if !csum {
            super::capture::frame(&buffer[header..]);
        }
        // SAFETY: буфер не используется до завершения отправки: ячейки заняты
        // и освободятся только через tx_next.
        if unsafe { state.nic.tx_post(index, buffer, offload) } {
            metrics::TX_FRAMES.inc();
        } else {
            state.tx_cells.give(index);
            metrics::TX_DROPPED.inc();
        }
        result
    }
}

/// Сколько ждать карту, которая не поднимается после сброса, мкс.
/// `WSOS_NIC_DOWN_S` при сборке — для тестов.
const DEVICE_DOWN_US: u64 = match option_env!("WSOS_NIC_DOWN_S") {
    Some(s) => crate::smp::parse_u64(s),
    None => 15 * 60,
} * 1_000_000;

/// Неработающие карты: сеть (`None` — основная), с какого времени и сказано ли
/// о ней.
static DOWN: IrqMutex<Vec<(Option<usize>, u64, bool)>> = IrqMutex::new("network cards down", Vec::new());

/// Состояние карты сети `link` изменилось или она всё ещё не работает.
///
/// Повторы драйвера идут без предела, но причина бывает и в самой загрузке:
/// устройство после сброса отказало в разгрузке, под которую сделаны буферы, и
/// других кадров драйвер не пошлёт. Через четверть часа без основной карты
/// машина перезагружается: без неё её всё равно никто не поправит (аудит
/// 2026-12-21, Д-4). Карта частной сети на это не влияет: машина доступна и
/// обслуживает клиентов.
fn card_down(link: Option<usize>, since: Option<u64>) {
    let now = crate::time::uptime_us();
    let mut late = false;
    let longest = {
        let mut down = DOWN.lock();
        match since {
            None => down.retain(|d| d.0 != link),
            Some(at) => {
                let i = down.iter().position(|d| d.0 == link).unwrap_or_else(|| {
                    down.push((link, at, false));
                    down.len() - 1
                });
                down[i].1 = at;
                late = now.saturating_sub(at) >= DEVICE_DOWN_US && !core::mem::replace(&mut down[i].2, true);
            }
        }
        down.iter().map(|d| now.saturating_sub(d.1)).max()
    };
    crate::metrics::NET_DEVICE_DOWN_S.set(longest.map_or(0, |us| us / 1_000_000));
    if !late {
        return;
    }
    let after = DEVICE_DOWN_US / 1_000_000;
    let Some(link) = link else {
        crate::executor::spawn(async move {
            // Пока задача ждала очереди, карта могла вернуться.
            if !DOWN.lock().iter().any(|d| d.0.is_none()) {
                return;
            }
            let why = alloc::format!("the main network card has not come back after a reset for {after} s: rebooting");
            log!("net", "ERROR: {why}");
            crate::audit::record("net", &why);
            crate::boot::reboot_clean().await
        });
        return;
    };
    let why = alloc::format!(
        "the card of the private network {} has not come back after a reset for {after} s",
        super::links::name(link)
    );
    log!("net", "ERROR: {why}: the other cards work, no reboot");
    crate::audit::record("net", &why);
}
