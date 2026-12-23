//! Драйвер netvsc (фича `drv-netvsc`): сетевая карта на шине VMBus — Hyper-V и
//! Azure. Шина и канал — `vmbus.rs`, формат пакетов — крейт `hyperv`.
//!
//! Приём: хост складывает кадры в общий буфер на [`RECEIVE_FRAMES`] страниц и
//! называет их места, драйвер копирует кадр в буфер адаптера и возвращает
//! место. Заголовок копируется до разбора: поменять его после проверки хост
//! не может. Отправка — без копии: пакет называет страницы кадра, а заголовок
//! RNDIS лежит отдельно, в [`NetvscNic::headers`].
//!
//! Канал один (без vRSS), карта видна только через хост (без SR-IOV).
//! Прерывание шины будит исполнитель, кольцо читает опрос сети.

use super::QUEUE_SIZE;
use super::device::{TSO, TSO_FRAME};
use super::nic::{RxChecksum, TxOffload};
use crate::{memory, metrics, time, vmbus};
use alloc::boxed::Box;
use alloc::collections::VecDeque;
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
const TIMEOUT_US: u64 = 2_000_000;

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

pub struct NetvscNic {
    channel: vmbus::Channel,
    /// Когда канал отозван или кольцо испорчено: сам он не вернётся.
    dead_since: Option<u64>,
    link: bool,
    mac: [u8; 6],
    mtu: usize,
    able: Capabilities,
    receive: vmbus::Shared,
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
    /// Свободные буферы приёма адаптера.
    posted: VecDeque<usize>,
    /// Кадр, снятый `rx_next`, ждёт `rx_finish`.
    taken: Option<Place>,
    tcp_ok: bool,
    /// Пакеты хоста, ответ на которые не поместился в кольцо.
    answers: VecDeque<u64>,
    /// Буферы адаптера, которые читает хост, и прочитанные им.
    in_flight: [bool; QUEUE_SIZE],
    done: VecDeque<usize>,
}

impl NetvscNic {
    pub fn open(offer: &Offer) -> Result<Self, &'static str> {
        let memory = |frames| vmbus::Shared::new(frames).ok_or("no memory for the network card");
        let mut nic = Self {
            channel: vmbus::open(offer, RING_FRAMES)?,
            dead_since: None,
            link: true,
            mac: [0; 6],
            mtu: MTU,
            able: Capabilities::default(),
            receive: memory(RECEIVE_FRAMES)?,
            headers: memory((QUEUE_SIZE * HEADER_ROOM).div_ceil(PAGE) as u64)?,
            control: memory(1)?,
            next_request: 1,
            reply: Box::new([0; REPLY]),
            reply_len: 0,
            control_sent: false,
            packet: alloc::vec![0; PACKET].into_boxed_slice(),
            places: VecDeque::with_capacity(BACKLOG),
            posted: VecDeque::with_capacity(QUEUE_SIZE),
            taken: None,
            tcp_ok: false,
            answers: VecDeque::new(),
            in_flight: [false; QUEUE_SIZE],
            done: VecDeque::with_capacity(QUEUE_SIZE),
        };
        let version = nic.negotiate(&memory(SEND_FRAMES)?)?;
        nic.configure()?;
        log!(
            "net",
            "netvsc: version {}.{}, MAC {}, MTU {}, link {}, TCP checksums {}/{}, segmentation {}",
            version >> 16,
            version & 0xffff,
            EthernetAddress(nic.mac),
            nic.mtu,
            if nic.link { "up" } else { "down" },
            nic.able.tcp4,
            nic.able.tcp6,
            nic.offload().1,
        );
        Ok(nic)
    }

    /// Версия протокола и общая память.
    fn negotiate(&mut self, send: &vmbus::Shared) -> Result<u32, &'static str> {
        let version = VERSIONS.into_iter().find_map(|version| {
            match self.ask(Setup::Version(version)) {
                Ok(true) => Some(Ok(version)),
                Ok(false) => None,
                Err(e) => Some(Err(e)),
            }
        });
        let version = version.ok_or("netvsc: the host knows none of our versions")??;
        let frame = (MTU + ETH_HEADER) as u32;
        for setup in [Setup::Config { frame }, Setup::Ndis] {
            self.channel
                .send(Kind::InBand, 0, &setup.packet())
                .map_err(|_| "netvsc: cannot send a packet")?;
        }
        let receive = self.channel.share(&self.receive)?;
        let send = self.channel.share(send)?;
        for setup in [Setup::Receive { gpadl: receive }, Setup::Send { gpadl: send }] {
            if !self.ask(setup)? {
                return Err("netvsc: the host refused a buffer");
            }
        }
        Ok(version)
    }

    fn ask(&mut self, setup: Setup) -> Result<bool, &'static str> {
        let mut answer = [0; 64];
        let answer = self.channel.request(CONTROL, &setup.packet(), &mut answer)?;
        Ok(setup.accepted(answer))
    }

    /// Адрес, MTU, разгрузка; последним — приём кадров.
    fn configure(&mut self) -> Result<(), &'static str> {
        self.request(Request::Initialize)?;
        self.mac = *self
            .request(Request::Query(oid::MAC, &[]))?
            .first_chunk()
            .ok_or("netvsc: no MAC address")?;
        if self.mac == [0; 6] || self.mac[0] & 1 != 0 {
            return Err("netvsc: bad MAC address");
        }
        let number = |data: &[u8]| data.first_chunk().copied().map(u32::from_le_bytes);
        // 1280 — наименьший MTU для IPv6.
        if let Some(mtu) = number(self.request(Request::Query(oid::MAX_FRAME, &[]))?) {
            self.mtu = (mtu as usize).clamp(1280, MTU);
        }
        self.link = number(self.request(Request::Query(oid::LINK, &[]))?) == Some(0);
        if TSO {
            match self.request(Request::Query(oid::CAPABILITIES, &Capabilities::QUESTION)) {
                Ok(data) => self.able = Capabilities::parse(data).unwrap_or_default(),
                Err(e) => log!("net", "netvsc: offload is off: {e}"),
            }
        }
        // Сегменты короче кадра адаптера хост резать не обязан.
        if !self.able.tcp4 || (self.able.segment4 as usize) < TSO_FRAME {
            self.able.segment4 = 0;
        }
        // Хост мог помнить настройки прошивки: выключенное выключается явно.
        let parameters = self.able.parameters();
        if let Err(e) = self.request(Request::Set(oid::OFFLOAD, &parameters)) {
            log!("net", "netvsc: offload is off: {e}");
            self.able = Capabilities::default();
        }
        self.request(Request::Set(oid::PACKET_FILTER, &net::FILTER))?;
        Ok(())
    }

    /// Управляющее сообщение и ожидание ответа опросом: данные ответа. Только
    /// при открытии карты, по одному.
    fn request(&mut self, request: Request) -> Result<&[u8], &'static str> {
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
            if self.dead_since.is_some() {
                return Err("netvsc: the channel is gone");
            }
            if time::uptime_us() > until {
                return Err("netvsc: no answer to a request");
            }
            core::hint::spin_loop();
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
        if self.dead_since.is_some() {
            return;
        }
        if self.channel.gone() {
            log!("net", "ERROR: netvsc: the host has removed the card");
            self.dead_since = Some(time::uptime_us());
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
                    self.dead_since = Some(time::uptime_us());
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
                // Таблица каналов и появление карты SR-IOV: не нужны.
                Received::InBand { .. } => {}
                other => log!("net", "netvsc: skipped packet {other:?}"),
            }
        }
        self.packet = buffer;
        self.answer();
    }

    /// Отправка `transaction` завершена.
    fn sent(&mut self, transaction: u64, payload: &[u8]) {
        if transaction == CONTROL {
            self.control_sent = true;
            return;
        }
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
                    self.dead_since = Some(time::uptime_us());
                    return;
                }
            }
        }
    }

    /// С каких пор карта не работает.
    pub fn down_since(&self) -> Option<u64> {
        self.dead_since
    }

    pub fn link_up(&self) -> bool {
        self.link && self.dead_since.is_none()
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
    pub unsafe fn rx_post(&mut self, index: usize, _buf: &mut [u8]) {
        self.posted.push_back(index);
    }

    /// Кадр или непрочитанный пакет: им может оказаться и завершённая отправка.
    pub fn rx_ready(&self) -> bool {
        self.dead_since.is_none() && (!self.places.is_empty() || self.channel.has_input())
    }

    pub fn rx_next(&mut self) -> Option<usize> {
        if self.places.is_empty() {
            self.pump();
        }
        if self.dead_since.is_some() || self.places.is_empty() {
            return None;
        }
        let index = self.posted.pop_front()?;
        self.taken = self.places.pop_front();
        Some(index)
    }

    /// # Safety
    /// См. `Nic::rx_finish`.
    pub unsafe fn rx_finish(&mut self, _index: usize, buf: &mut [u8]) -> (usize, usize) {
        let place = self.taken.take().expect("rx_finish without rx_next");
        let mut head = [0; HEAD];
        let head = &mut head[..place.len.min(HEAD)];
        self.copy(place.offset, head);
        // Кадр с меткой VLAN предназначен не этой машине.
        let frame = net::frame(head, place.len).filter(|f| f.len <= buf.len() && f.vlan == 0);
        let len = match frame {
            Some(frame) => {
                self.tcp_ok = frame.tcp_ok;
                self.copy(place.offset + frame.start, &mut buf[..frame.len]);
                frame.len
            }
            None => {
                metrics::RX_BAD_LENGTH.inc();
                0
            }
        };
        self.answers.extend(place.packet);
        (0, len)
    }

    pub fn rx_checksum(&self) -> RxChecksum {
        if self.tcp_ok && self.able.tcp4 { RxChecksum::TcpOk } else { RxChecksum::Unknown }
    }

    pub fn can_send(&self) -> bool {
        self.dead_since.is_none() && self.channel.room() >= SEND_ROOM
    }

    /// # Safety
    /// См. `Nic::tx_post`.
    pub unsafe fn tx_post(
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

    pub fn tx_done_ready(&mut self) -> bool {
        self.pump();
        !self.done.is_empty()
    }

    pub fn tx_next(&mut self) -> Option<usize> {
        if self.done.is_empty() {
            self.pump();
        }
        self.done.pop_front()
    }

    /// # Safety
    /// См. `Nic::tx_finish`.
    pub unsafe fn tx_finish(&mut self, _index: usize, _buf: &[u8]) -> bool {
        true
    }

    pub fn flush(&mut self) {
        if self.dead_since.is_some() {
            return;
        }
        self.answer();
        self.channel.flush();
    }
}
