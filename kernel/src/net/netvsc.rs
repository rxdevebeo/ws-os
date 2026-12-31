//! Драйвер netvsc (фича `drv-netvsc`): сетевая карта на шине VMBus — Hyper-V и
//! Azure. Шина и канал — `vmbus.rs`, формат пакетов — крейт `hyperv`.
//!
//! Приём: хост складывает кадры в общий буфер на [`RECEIVE_FRAMES`] страниц и
//! называет их места, драйвер копирует кадр в буфер адаптера и возвращает
//! место. Заголовок копируется до разбора: поменять его после проверки хост
//! не может. Отправка — без копии: пакет называет страницы кадра, а заголовок
//! RNDIS лежит отдельно, в [`Card::headers`].
//!
//! Канал один (без vRSS). Рядом хост может дать и саму карту: тогда кадры идут
//! мимо него (`mana.rs`), а этот канал остаётся запасным путём и приносит
//! широковещательные кадры. Прерывание шины будит исполнитель, кольцо читает опрос сети.
//!
//! Кольцо испорчено, отправка зависла или хост снял карту — канал закрывается и
//! открывается заново в той же памяти ([`rise`]), с паузой между попытками.
//! Снятую карту драйвер ждёт: хост предложит её снова. Каждый опрос сети делает
//! шаг и хоста не ждёт ([`NetvscNic::maintain`]).

use super::QUEUE_SIZE;
use super::device::{TSO, TSO_FRAME};
use super::mana::{self, Buffer, Fast, Step};
use super::nic::{RxChecksum, TxOffload, TxWatch};
use crate::{memory, metrics, time, vmbus};
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use smoltcp::wire::EthernetAddress;
use wsos_hyperv::PAGE;
use wsos_hyperv::message::Offer;
use wsos_hyperv::net::{
    self, Capabilities, Content, HEADER, Offload, Reply, Request, Setup, VERSIONS, oid,
};
use wsos_hyperv::ring::{Kind, Range, Received, SendError};

const MTU: usize = 1500;
const ETH_HEADER: usize = 14;
/// Страниц в кольце канала: отправке [`QUEUE_SIZE`] кадров хватает с запасом.
const RING_FRAMES: u64 = 33;
/// Буфер приёма, 2 МиБ: больше тысячи кадров.
const RECEIVE_FRAMES: u64 = 512;
/// Буфер отправки драйверу не нужен, но OpenVMM ждёт оба буфера.
const SEND_FRAMES: u64 = 16;
/// Место под заголовок кадра: степень двойки, не пересекает страницу.
const HEADER_ROOM: usize = 128;
/// Страниц в кадре отправки: до 64 КиБ с любого смещения.
const FRAME_PAGES: usize = 17;
/// Столько свободного места в кольце нужно, чтобы взять кадр: пакет с самым
/// длинным списком страниц и ответы на принятое.
const SEND_ROOM: usize = 1024;
/// Принятых кадров ждёт обработки, не больше: дальше кольцо не читается.
const BACKLOG: usize = 2048;
/// Начало сообщения хоста: заголовок и сведения о кадре.
const HEAD: usize = 256;
/// Наибольший пакет кольца и наибольшее управляющее сообщение.
const PACKET: usize = 4096;
const REPLY: usize = 512;
/// Номер пакета с управляющим сообщением; у кадров — индекс буфера и 1.
const CONTROL: u64 = 1 << 32;
/// Номера просьб переключить путь кадров: от этого и дальше.
const PATH: u64 = 2 << 32;
/// Буферов приёма остаётся этому каналу, когда кадры идут через карту.
const KEEP: usize = 32;
const TIMEOUT_US: u64 = 2_000_000;
/// Пауза перед повторным подъёмом карты: первая и наибольшая.
const RETRY_MIN_US: u64 = 100_000;
const RETRY_MAX_US: u64 = 60_000_000;
/// Сборка с `WSOS_NETVSC_FAULT_TEST` (стенд Azure): через 20 с после старта и
/// затем каждые 30 с карта ломается — по очереди «испорчено кольцо» и «отправка
/// зависла». Со значением `dead` она после первого раза не поднимается.
const FAULT_TEST: Option<&str> = option_env!("WSOS_NETVSC_FAULT_TEST");
const FAULT_TEST_FIRST_US: u64 = 20_000_000;
const FAULT_TEST_PERIOD_US: u64 = 30_000_000;

const _: () = assert!(HEADER <= HEADER_ROOM && HEADER_ROOM.is_power_of_two());
const _: () = assert!(TSO_FRAME <= (FRAME_PAGES - 1) * PAGE);

/// Место кадра в буфере приёма.
#[derive(Clone, Copy)]
struct Place {
    offset: usize,
    len: usize,
    /// Пакет хоста, последний кадр которого здесь: после копии место вернуть.
    packet: Option<u64>,
}

/// Карта и её канал.
struct Card {
    offer: Offer,
    channel: vmbus::Channel,
    /// Память колец.
    rings: vmbus::Shared,
    /// Почему канал больше не работает.
    dead: Option<&'static str>,
    link: bool,
    mac: [u8; 6],
    mtu: usize,
    able: Capabilities,
    /// Какой карта открылась первый раз: под это сделаны буферы адаптера.
    known: Option<([u8; 6], usize, Capabilities)>,
    receive: vmbus::Shared,
    send: vmbus::Shared,
    /// Заголовки кадров отправки, по [`HEADER_ROOM`] на буфер адаптера.
    headers: vmbus::Shared,
    /// Управляющее сообщение хосту.
    control: vmbus::Shared,
    next_request: u32,
    /// Последний ответ на управляющее сообщение и его длина.
    reply: Box<[u8; REPLY]>,
    reply_len: usize,
    /// Хост прочитал управляющее сообщение.
    control_sent: bool,
    /// Пакет, прочитанный из кольца.
    packet: Box<[u8]>,
    /// Принятые кадры в порядке прихода.
    places: VecDeque<Place>,
    /// Пакеты хоста, ответ на которые не поместился в кольцо.
    answers: VecDeque<u64>,
    /// Буферы адаптера, которые читает хост, и прочитанные им.
    in_flight: [bool; QUEUE_SIZE],
    done: VecDeque<usize>,
    /// Завершений отправки не ждут: проверка сторожа (`WSOS_NETVSC_FAULT_TEST`).
    deaf: bool,
    tx_watch: TxWatch,
    /// Просьб переключить путь было; ждём ответа на последнюю: пустить кадры
    /// через карту.
    path_asked: u64,
    path_waits: bool,
    /// Хост пустил кадры через карту.
    path_open: bool,
    /// Хост сказал, что карту забирает.
    card_leaves: bool,
}

/// Закрывает канал, если он был открыт, и открывает заново.
async fn rise(mut card: Box<Card>) -> (Box<Card>, Result<u32, &'static str>) {
    let version = card.run().await;
    (card, version)
}

type Rising = Pin<Box<dyn Future<Output = (Box<Card>, Result<u32, &'static str>)> + Send>>;

/// Где принятый кадр.
enum Taken {
    /// В буфере приёма хоста.
    Host(Place),
    /// Уже в буфере адаптера: столько байт.
    Card(usize),
}

pub struct NetvscNic {
    /// `None` — карта у [`Self::rising`].
    card: Option<Box<Card>>,
    rising: Option<Rising>,
    /// Карта работает.
    live: bool,
    stopped_at: u64,
    /// Подъём не удался: с каких пор карты нет.
    down_since: Option<u64>,
    retry_us: u64,
    next_test_fault: u64,
    test_faults: u64,
    /// Не меняются после открытия: под них сделаны буферы адаптера.
    mac: [u8; 6],
    mtu: usize,
    able: Capabilities,
    /// Свободные буферы приёма адаптера.
    posted: VecDeque<Buffer>,
    /// Кадр, снятый `rx_next`, ждёт `rx_finish`.
    taken: Option<Taken>,
    /// Карта, которой можно отдать кадры мимо хоста.
    fast: Fast,
    /// Буферы отправки, которые вернула карта, когда её закрыли.
    done: VecDeque<usize>,
    tcp_ok: bool,
}

impl Card {
    fn new(offer: &Offer) -> Result<Self, &'static str> {
        let memory = |frames| vmbus::Shared::new(frames).ok_or("no memory for the network card");
        let rings = memory(2 * RING_FRAMES)?;
        Ok(Self {
            offer: *offer,
            channel: vmbus::Channel::new(offer, rings)?,
            rings,
            dead: None,
            link: true,
            mac: [0; 6],
            mtu: MTU,
            able: Capabilities::default(),
            known: None,
            receive: memory(RECEIVE_FRAMES)?,
            send: memory(SEND_FRAMES)?,
            headers: memory((QUEUE_SIZE * HEADER_ROOM).div_ceil(PAGE) as u64)?,
            control: memory(1)?,
            next_request: 1,
            reply: Box::new([0; REPLY]),
            reply_len: 0,
            control_sent: false,
            packet: alloc::vec![0; PACKET].into_boxed_slice(),
            places: VecDeque::with_capacity(BACKLOG),
            answers: VecDeque::new(),
            in_flight: [false; QUEUE_SIZE],
            done: VecDeque::with_capacity(QUEUE_SIZE),
            deaf: false,
            tx_watch: TxWatch::new(),
            path_asked: 0,
            path_waits: false,
            path_open: false,
            card_leaves: false,
        })
    }

    /// Подъём карты с нуля; возврат — версия протокола.
    async fn run(&mut self) -> Result<u32, &'static str> {
        if self.known.is_some() {
            self.close().await?;
        }
        self.channel.open().await?;
        let version = self.negotiate().await?;
        self.configure().await?;
        self.known.get_or_insert((self.mac, self.mtu, self.able));
        Ok(version)
    }

    /// Закрывает прежний канал. После этого хост не читает и не пишет ничего из
    /// памяти карты и адаптера.
    async fn close(&mut self) -> Result<(), &'static str> {
        let rescinded = self.channel.close().await?;
        for (index, busy) in self.in_flight.iter_mut().enumerate() {
            if core::mem::take(busy) {
                self.done.push_back(index);
            }
        }
        self.places.clear();
        self.answers.clear();
        if rescinded {
            // Своего срока у ожидания нет: без карты машина перезагрузится сама.
            self.offer = loop {
                match vmbus::offered(self.offer.instance) {
                    Some(offer) => break offer,
                    None if !vmbus::active() => return Err("no bus"),
                    None => vmbus::pause().await,
                }
            };
        }
        self.channel = vmbus::Channel::new(&self.offer, self.rings)?;
        self.dead = None;
        self.deaf = false;
        self.link = true;
        (self.path_waits, self.path_open, self.card_leaves) = (false, false, false);
        self.tx_watch = TxWatch::new();
        Ok(())
    }

    fn die(&mut self, why: &'static str) {
        self.dead.get_or_insert(why);
    }

    /// Версия протокола и общая память.
    async fn negotiate(&mut self) -> Result<u32, &'static str> {
        let mut versions = VERSIONS.into_iter();
        let version = loop {
            let version = versions.next().ok_or("netvsc: the host knows none of our versions")?;
            if self.ask(Setup::Version(version)).await? {
                break version;
            }
        };
        let frame = (MTU + ETH_HEADER) as u32;
        // Без этого хост не предложит карту (`mana.rs`).
        for setup in [Setup::Config { frame, card: true }, Setup::Ndis] {
            self.channel
                .send(Kind::InBand, 0, &setup.packet())
                .map_err(|_| "netvsc: cannot send a packet")?;
        }
        let receive = self.channel.share(&self.receive).await?;
        let send = self.channel.share(&self.send).await?;
        for setup in [Setup::Receive { gpadl: receive }, Setup::Send { gpadl: send }] {
            if !self.ask(setup).await? {
                return Err("netvsc: the host refused a buffer");
            }
        }
        Ok(version)
    }

    async fn ask(&mut self, setup: Setup) -> Result<bool, &'static str> {
        let mut answer = [0; 64];
        let answer = self.channel.request(CONTROL, &setup.packet(), &mut answer).await?;
        Ok(setup.accepted(answer))
    }

    /// Адрес, MTU, разгрузка; последним — приём кадров.
    async fn configure(&mut self) -> Result<(), &'static str> {
        self.request(Request::Initialize).await?;
        self.mac = *self
            .request(Request::Query(oid::MAC, &[])).await?
            .first_chunk()
            .ok_or("netvsc: no MAC address")?;
        if self.mac == [0; 6] || self.mac[0] & 1 != 0 {
            return Err("netvsc: bad MAC address");
        }
        let number = |data: &[u8]| data.first_chunk().copied().map(u32::from_le_bytes);
        // 1280 — наименьший MTU для IPv6.
        if let Some(mtu) = number(self.request(Request::Query(oid::MAX_FRAME, &[])).await?) {
            self.mtu = (mtu as usize).clamp(1280, MTU);
        }
        self.link = number(self.request(Request::Query(oid::LINK, &[])).await?) == Some(0);
        self.able = Capabilities::default();
        if TSO {
            match self.request(Request::Query(oid::CAPABILITIES, &Capabilities::QUESTION)).await {
                Ok(data) => self.able = Capabilities::parse(data).unwrap_or_default(),
                Err(e) => log!("net", "netvsc: offload is off: {e}"),
            }
        }
        // Сегменты короче кадра адаптера хост резать не обязан.
        if !self.able.tcp4 || (self.able.segment4 as usize) < TSO_FRAME {
            self.able.segment4 = 0;
        }
        if let Some((mac, mtu, able)) = self.known {
            let same = self.mac == mac
                && self.mtu >= mtu
                && self.able.tcp4 >= able.tcp4
                && self.able.tcp6 >= able.tcp6
                && self.able.segment4 >= able.segment4;
            (self.mac, self.mtu, self.able) = (mac, mtu, able);
            if !same {
                return Err("netvsc: the card has come back with another address or fewer abilities");
            }
        }
        // Хост мог помнить настройки прошивки: выключенное выключается явно.
        let parameters = self.able.parameters();
        if let Err(e) = self.request(Request::Set(oid::OFFLOAD, &parameters)).await {
            if self.known.is_some() {
                return Err(e);
            }
            log!("net", "netvsc: offload is off: {e}");
            self.able = Capabilities::default();
        }
        self.request(Request::Set(oid::PACKET_FILTER, &net::FILTER)).await?;
        Ok(())
    }

    /// Управляющее сообщение: данные ответа. Только при подъёме карты, по одному.
    async fn request(&mut self, request: Request<'_>) -> Result<&[u8], &'static str> {
        let id = self.next_request;
        self.next_request += 1;
        let (message, len) = request.message(id).ok_or("netvsc: the request is too long")?;
        // SAFETY: страница наша; прошлое сообщение хост уже прочитал.
        unsafe { self.control.at::<[u8; net::REQUEST]>(0).cast_mut().write_volatile(message) };
        let range = [Range {
            bytes: len as u32,
            offset: 0,
            frames: &[self.control.phys / PAGE as u64],
        }];
        (self.reply_len, self.control_sent) = (0, false);
        self.channel
            .send(Kind::Direct(&range), CONTROL, &net::rndis(Content::Control))
            .map_err(|_| "netvsc: cannot send a packet")?;
        let until = time::uptime_us() + TIMEOUT_US;
        loop {
            self.pump();
            let ours = Reply::parse(&self.reply[..self.reply_len]).is_some_and(|r| r.id == id);
            if ours && self.control_sent {
                break;
            }
            if let Some(why) = self.dead {
                return Err(why);
            }
            if time::uptime_us() > until {
                return Err("netvsc: no answer to a request");
            }
            vmbus::pause().await;
        }
        let reply = Reply::parse(&self.reply[..self.reply_len]).ok_or("netvsc: bad answer")?;
        if reply.status != 0 {
            let what = match request {
                Request::Initialize => 0,
                Request::Query(oid, _) | Request::Set(oid, _) => oid,
            };
            log!("net", "netvsc: request {what:#x}: status {:#x}", reply.status);
            return Err("netvsc: the host refused a request");
        }
        Ok(reply.data)
    }

    /// Разбирает пакеты хоста: принятые кадры, завершённые отправки,
    /// управляющие сообщения.
    fn pump(&mut self) {
        if self.dead.is_some() {
            return;
        }
        if self.channel.gone() {
            self.die("the host has removed the card");
            return;
        }
        self.answer();
        let mut buffer = core::mem::take(&mut self.packet);
        while self.places.len() < BACKLOG {
            let packet = match self.channel.receive(&mut buffer) {
                Ok(Some(packet)) => packet,
                Ok(None) => break,
                Err(e) => {
                    log!("net", "ERROR: netvsc: incoming ring: {e:?}");
                    self.die("the incoming ring is broken");
                    break;
                }
            };
            match packet.kind {
                Received::Completion { transaction } => self.sent(transaction, packet.payload),
                Received::TransferPages { transaction, set: net::RECEIVE_BUFFER, ranges } => {
                    let before = self.places.len();
                    for (len, offset) in ranges {
                        self.arrived(offset as usize, len as usize);
                    }
                    // Место возвращается после последнего кадра пакета.
                    let grew = self.places.len() > before;
                    match self.places.back_mut().filter(|_| grew) {
                        Some(place) => place.packet = transaction,
                        None => self.answers.extend(transaction),
                    }
                }
                // Таблица каналов не нужна.
                Received::InBand { .. } => {
                    if net::card(packet.payload) == Some(None) {
                        self.card_leaves = true;
                    }
                }
                other => log!("net", "netvsc: skipped packet {other:?}"),
            }
        }
        self.packet = buffer;
        self.answer();
        // Без связи хост вправе держать кадры.
        if !self.link || !self.in_flight.contains(&true) {
            self.tx_watch = TxWatch::new();
        } else if self.tx_watch.expired() {
            self.die("the host does not take frames");
        }
    }

    /// Отправка `transaction` завершена.
    fn sent(&mut self, transaction: u64, payload: &[u8]) {
        if transaction == CONTROL {
            self.control_sent = true;
            return;
        }
        if transaction >= PATH {
            if transaction == PATH + self.path_asked && self.path_waits {
                (self.path_waits, self.path_open) = (false, true);
            }
            return;
        }
        if self.deaf {
            return;
        }
        self.tx_watch = TxWatch::new();
        let index = transaction.wrapping_sub(1) as usize;
        match self.in_flight.get_mut(index) {
            Some(busy) if *busy => {
                *busy = false;
                self.done.push_back(index);
                if !net::sent(payload) {
                    metrics::TX_DROPPED.inc();
                }
            }
            _ => log!("net", "netvsc: answer to an unknown packet {transaction:#x}"),
        }
    }

    /// Сообщение хоста в буфере приёма. Длина и смещение — с его слов.
    fn arrived(&mut self, offset: usize, len: usize) {
        let whole = RECEIVE_FRAMES as usize * PAGE;
        if len < 8 || offset.checked_add(len).is_none_or(|end| end > whole) {
            metrics::RX_BAD_LENGTH.inc();
            return;
        }
        let mut kind = [0; 8];
        self.copy(offset, &mut kind);
        if net::is_frame(&kind) {
            self.places.push_back(Place { offset, len, packet: None });
            return;
        }
        let mut message = [0; REPLY];
        let len = len.min(REPLY);
        self.copy(offset, &mut message[..len]);
        let message = &message[..len];
        if let Some(up) = net::link_change(message) {
            if self.link != up {
                log!("net", "netvsc: link {}", if up { "up" } else { "down" });
            }
            self.link = up;
        } else if Reply::parse(message).is_some() {
            self.reply[..len].copy_from_slice(message);
            self.reply_len = len;
        }
    }

    /// Копия куска буфера приёма.
    fn copy(&self, offset: usize, to: &mut [u8]) {
        assert!(offset + to.len() <= RECEIVE_FRAMES as usize * PAGE);
        // SAFETY: источник — внутри общих кадров (проверено), они не
        // освобождаются и с памятью ядра не пересекаются. Хост может писать в
        // них одновременно: годятся любые байты, решения — только по копии.
        unsafe {
            let from = self.receive.at::<u8>(0).add(offset);
            core::ptr::copy_nonoverlapping(from, to.as_mut_ptr(), to.len());
        }
    }

    /// Возвращает хосту места обработанных пакетов, пока ответы помещаются.
    fn answer(&mut self) {
        while let Some(&packet) = self.answers.front() {
            match self.channel.queue(Kind::Completion, packet, &net::TAKEN) {
                Ok(()) => _ = self.answers.pop_front(),
                Err(SendError::Full(_)) => return,
                Err(e) => {
                    log!("net", "ERROR: netvsc: outgoing ring: {e:?}");
                    self.die("the outgoing ring is broken");
                    return;
                }
            }
        }
    }

    /// Просит хост вести кадры через карту или снова через этот канал.
    fn switch(&mut self, card: bool) {
        self.path_asked += 1;
        (self.path_waits, self.path_open) = (card, false);
        let number = PATH + self.path_asked;
        if self.channel.send(Kind::Request, number, &net::path(card)).is_err() {
            self.die("cannot switch the path of frames");
        }
    }

    fn can_send(&self) -> bool {
        self.dead.is_none() && self.channel.room() >= SEND_ROOM
    }

    /// # Safety
    /// См. `Nic::tx_post`.
    unsafe fn tx_post(
        &mut self,
        index: usize,
        buf: &mut [u8],
        offload: Option<TxOffload>,
    ) -> bool {
        if !self.can_send() || self.in_flight[index] {
            return false;
        }
        let offload = offload.map(|o| Offload {
            tcp: o.l4,
            v6: o.v6,
            // Один сегмент резать нечего: хосту — только сумма.
            mss: o.mss.filter(|&mss| buf.len() - o.payload > mss.into()),
        });
        let (header, header_len) = net::header(buf, offload);
        let header_at = index * HEADER_ROOM;
        // SAFETY: место заголовка — этого буфера, хост его не читает.
        unsafe { self.headers.at::<[u8; HEADER]>(header_at).cast_mut().write_volatile(header) };
        let header_phys = self.headers.phys + header_at as u64;
        // Память адаптера непрерывна и физически.
        let phys = memory::virt_to_phys(buf.as_ptr() as u64).expect("TX buffer is not mapped");
        let offset = phys as usize % PAGE;
        let pages = (offset + buf.len()).div_ceil(PAGE);
        if pages > FRAME_PAGES {
            return false;
        }
        let frames: [u64; FRAME_PAGES] =
            core::array::from_fn(|i| phys / PAGE as u64 + i as u64);
        let ranges = [
            Range {
                bytes: header_len as u32,
                offset: (header_phys % PAGE as u64) as u32,
                frames: &[header_phys / PAGE as u64],
            },
            Range { bytes: buf.len() as u32, offset: offset as u32, frames: &frames[..pages] },
        ];
        let packet = net::rndis(Content::Frame);
        if self.channel.queue(Kind::Direct(&ranges), index as u64 + 1, &packet).is_err() {
            return false;
        }
        self.in_flight[index] = true;
        true
    }
}

impl NetvscNic {
    pub fn open(offer: &Offer) -> Result<Self, &'static str> {
        let (card, version) = vmbus::wait(rise(Box::new(Card::new(offer)?)));
        let version = version?;
        let now = time::uptime_us();
        let nic = Self {
            mac: card.mac,
            mtu: card.mtu,
            able: card.able,
            live: true,
            rising: None,
            stopped_at: now,
            down_since: None,
            retry_us: RETRY_MIN_US,
            next_test_fault: now + FAULT_TEST_FIRST_US,
            test_faults: 0,
            posted: VecDeque::with_capacity(QUEUE_SIZE),
            taken: None,
            tcp_ok: false,
            fast: Fast::new(card.mac),
            done: VecDeque::with_capacity(QUEUE_SIZE),
            card: Some(card),
        };
        log!(
            "net",
            "netvsc: version {}.{}, MAC {}, MTU {}, link {}, TCP checksums {}/{}, segmentation {}",
            version >> 16,
            version & 0xffff,
            EthernetAddress(nic.mac),
            nic.mtu,
            if nic.link_up() { "up" } else { "down" },
            nic.able.tcp4,
            nic.able.tcp6,
            nic.offload().1,
        );
        Ok(nic)
    }

    /// Работающая карта.
    fn working(&self) -> Option<&Card> {
        self.card.as_deref().filter(|c| self.live && c.dead.is_none())
    }

    /// Разбирает пакеты хоста; остановившуюся карту поднимает заново, по шагу за
    /// вызов. Пауза между попытками вдвое дольше после каждой неудачи, до минуты.
    fn maintain(&mut self) {
        let now = time::uptime_us();
        if self.live {
            let card = self.card.as_mut().expect("a live card is here");
            if let Some(mode) = FAULT_TEST
                && now >= self.next_test_fault
            {
                self.next_test_fault = now + FAULT_TEST_PERIOD_US;
                self.test_faults += 1;
                if mode == "dead" || self.test_faults % 2 == 1 {
                    card.die("test");
                } else {
                    card.deaf = true;
                }
            }
            card.pump();
            let Some(why) = card.dead else { return self.accelerate() };
            log!("net", "ERROR: netvsc: stopped: {why}; opening the channel again");
            metrics::NETVSC_RESETS.inc();
            self.live = false;
            self.stopped_at = now;
            self.retry_us = RETRY_MIN_US;
            // Принятое, но не разобранное теряется: TCP повторит.
            card.places.clear();
            // Без этого канала хост карту не держит.
            self.lose("the channel of the host is closed");
        }
        self.accelerate();
        let mut rising = match self.rising.take() {
            Some(rising) => rising,
            None => {
                let failed = self.down_since.is_some();
                if failed && now < self.stopped_at + self.retry_us {
                    return;
                }
                let card = self.card.take().expect("the card is not rising");
                Box::pin(rise(card))
            }
        };
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready((card, version)) = rising.as_mut().poll(&mut cx) else {
            self.rising = Some(rising);
            // Снятую карту хост может не вернуть: это тоже отказ.
            if now.saturating_sub(self.stopped_at) > TIMEOUT_US {
                self.down_since.get_or_insert(self.stopped_at);
            }
            return;
        };
        self.card = Some(card);
        let failed = match version {
            Ok(_) if FAULT_TEST == Some("dead") => Some("test"),
            Ok(_) => None,
            Err(e) => Some(e),
        };
        let since = self.down_since.unwrap_or(self.stopped_at);
        let Some(why) = failed else {
            log!("net", "netvsc: up again after {} ms", now.saturating_sub(since) / 1000);
            metrics::NETVSC_RECOVERED.inc();
            self.live = true;
            self.down_since = None;
            return;
        };
        self.down_since = Some(since);
        self.stopped_at = now;
        self.retry_us = (self.retry_us * 2).min(RETRY_MAX_US);
        log!("net", "netvsc: not up: {why}; again in {} ms", self.retry_us / 1000);
    }

    /// Шаг карты за хостом: поднять, пустить через неё кадры, закрыть.
    fn accelerate(&mut self) {
        match self.fast.poll(self.live) {
            Step::Same => {}
            Step::Ready => {
                while self.posted.len() > KEEP {
                    let Some(buffer) = self.posted.pop_back() else { break };
                    // SAFETY: буфер отдан карте в `rx_post` и ещё не вернулся.
                    if !unsafe { self.fast.post(buffer) } {
                        self.posted.push_back(buffer);
                        break;
                    }
                }
                self.fast.flush();
                self.switch(true);
            }
            Step::Lost => self.switch(false),
            Step::Closed(receiving, sending) => {
                self.posted.extend(receiving);
                self.done.extend(sending);
            }
        }
        let Some(card) = self.card.as_mut().filter(|_| self.live) else { return };
        if core::mem::take(&mut card.path_open) {
            self.fast.activate();
        }
        if core::mem::take(&mut card.card_leaves) {
            self.lose("the host takes the card away");
        }
    }

    fn switch(&mut self, to_card: bool) {
        if let Some(card) = self.card.as_mut().filter(|_| self.live) {
            card.switch(to_card);
        }
    }

    /// Дальше кадры идут через хост.
    fn lose(&mut self, why: &'static str) {
        if let Step::Lost = self.fast.drop_card(why) {
            self.switch(false);
        }
    }

    /// С каких пор карта не поднимается.
    pub fn down_since(&self) -> Option<u64> {
        self.down_since
    }

    /// Есть ли связь. Карта, которую поднимают, — не обрыв сети: она вернётся.
    pub fn link_up(&self) -> bool {
        self.working().is_none_or(|c| c.link)
    }

    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    pub fn mtu(&self) -> usize {
        self.mtu
    }

    pub fn offload(&self) -> (bool, bool) {
        (self.able.tcp4, self.able.segment4 != 0)
    }

    pub fn offload6(&self) -> bool {
        self.able.tcp6
    }

    pub fn tx_headroom(&self) -> usize {
        0
    }

    /// # Safety
    /// См. `Nic::rx_post`. Буфер до `rx_finish` не используется.
    pub unsafe fn rx_post(&mut self, index: usize, buf: &mut [u8]) {
        let buffer = (index, mana::piece(buf));
        // SAFETY: условие передаётся вызывающему.
        if self.posted.len() < KEEP || !unsafe { self.fast.post(buffer) } {
            self.posted.push_back(buffer);
        }
    }

    /// Кадр или непрочитанный пакет: им может оказаться и завершённая отправка.
    pub fn rx_ready(&self) -> bool {
        self.fast.has_input()
            || self.working().is_some_and(|c| !c.places.is_empty() || c.channel.has_input())
    }

    pub fn rx_next(&mut self) -> Option<usize> {
        match self.fast.receive() {
            Ok(Some((index, frame))) => {
                self.tcp_ok = frame.tcp_ok;
                self.taken = Some(Taken::Card(frame.len));
                return Some(index);
            }
            Ok(None) => {}
            Err(e) => self.lose(e),
        }
        if self.working().is_none_or(|c| c.places.is_empty()) {
            self.maintain();
        }
        self.working()?;
        let card = self.card.as_mut()?;
        if card.places.is_empty() {
            return None;
        }
        let (index, _) = self.posted.pop_front()?;
        self.taken = card.places.pop_front().map(Taken::Host);
        Some(index)
    }

    /// # Safety
    /// См. `Nic::rx_finish`.
    pub unsafe fn rx_finish(&mut self, _index: usize, buf: &mut [u8]) -> (usize, usize) {
        let place = match self.taken.take().expect("rx_finish without rx_next") {
            Taken::Host(place) => place,
            Taken::Card(len) => return (0, len),
        };
        let Some(card) = self.card.as_mut() else {
            return (0, 0);
        };
        let mut head = [0; HEAD];
        let head = &mut head[..place.len.min(HEAD)];
        card.copy(place.offset, head);
        // Кадр с меткой VLAN предназначен не этой машине.
        let frame = net::frame(head, place.len).filter(|f| f.len <= buf.len() && f.vlan == 0);
        let len = match frame {
            Some(frame) => {
                self.tcp_ok = frame.tcp_ok && self.able.tcp4;
                card.copy(place.offset + frame.start, &mut buf[..frame.len]);
                frame.len
            }
            None => {
                metrics::RX_BAD_LENGTH.inc();
                0
            }
        };
        card.answers.extend(place.packet);
        (0, len)
    }

    pub fn rx_checksum(&self) -> RxChecksum {
        if self.tcp_ok { RxChecksum::TcpOk } else { RxChecksum::Unknown }
    }

    pub fn can_send(&self) -> bool {
        if self.fast.active {
            return self.fast.can_send();
        }
        self.working().is_some_and(Card::can_send)
    }

    /// # Safety
    /// См. `Nic::tx_post`.
    pub unsafe fn tx_post(
        &mut self,
        index: usize,
        buf: &mut [u8],
        offload: Option<TxOffload>,
    ) -> bool {
        if self.fast.active {
            // SAFETY: условие передаётся вызывающему.
            return unsafe { self.fast.send(index, buf, offload) };
        }
        if self.working().is_none() {
            return false;
        }
        // SAFETY: условие передаётся вызывающему.
        self.card.as_mut().is_some_and(|c| unsafe { c.tx_post(index, buf, offload) })
    }

    pub fn tx_done_ready(&mut self) -> bool {
        self.maintain();
        self.fast.has_sent()
            || !self.done.is_empty()
            || self.card.as_ref().is_some_and(|c| !c.done.is_empty())
    }

    /// Кадр разбудит процессор: карта — своим прерыванием, хост — прерыванием
    /// шины. Пока кадры идут только через хост, их ищет опрос.
    pub fn wakes(&self) -> bool {
        self.fast.active
    }

    pub fn arm_wakeup(&mut self, tx: bool) {
        if self.fast.active
            && let Err(e) = self.fast.arm(tx)
        {
            self.lose(e);
        }
    }

    pub fn tx_next(&mut self) -> Option<usize> {
        match self.fast.sent() {
            Ok(None) => {}
            Ok(index) => return index,
            Err(e) => self.lose(e),
        }
        if let Some(index) = self.done.pop_front() {
            return Some(index);
        }
        if self.card.as_ref().is_none_or(|c| c.done.is_empty()) {
            self.maintain();
        }
        self.card.as_mut()?.done.pop_front()
    }

    /// # Safety
    /// См. `Nic::tx_finish`.
    pub unsafe fn tx_finish(&mut self, _index: usize, _buf: &[u8]) -> bool {
        true
    }

    pub fn flush(&mut self) {
        self.fast.flush();
        if self.working().is_none() {
            return;
        }
        if let Some(card) = self.card.as_mut() {
            card.answer();
            card.channel.flush();
        }
    }
}
