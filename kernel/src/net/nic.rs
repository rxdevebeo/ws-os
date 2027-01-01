//! Сетевая карта под адаптером smoltcp (`device.rs`).
//!
//! Адаптер владеет буферами и решает, что принять и что отправить (петля,
//! фильтр, бюджет, разгрузка TCP). Карта только ставит буферы в свои очереди
//! и возвращает их по индексу. Индекс буфера — номер в массивах адаптера;
//! соответствие индексов внутренним номерам очереди (токенам virtio,
//! `req_id` ENA) хранит карта.
//!
//! Буфер, отданный карте (`rx_post`, `tx_post`), адаптер не трогает, пока
//! карта не вернёт его индекс (`rx_next`, `tx_next`): устройство пишет и
//! читает его по DMA.

#[cfg(feature = "drv-ena")]
use super::ena::EnaNic;
#[cfg(feature = "drv-e1000")]
use super::intel::IntelNic;
#[cfg(feature = "drv-netvsc")]
use super::netvsc::NetvscNic;
#[cfg(feature = "drv-virtio-net")]
use super::virtio_net::VirtioNic;

/// Разгрузка отправки кадра TCP. Адаптер уже положил в поле контрольной
/// суммы TCP сумму псевдозаголовка; карта досчитывает сумму сегмента, а с
/// `mss` — режет кадр на сегменты.
#[derive(Clone, Copy)]
pub struct TxOffload {
    /// Смещение заголовка TCP от начала кадра.
    pub l4: usize,
    /// Смещение данных TCP (конец заголовков).
    pub payload: usize,
    /// Размер сегмента для разрезания.
    pub mss: Option<u16>,
    /// Кадр IPv6, а не IPv4.
    pub v6: bool,
}

/// Что карта знает о контрольной сумме принятого кадра.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RxChecksum {
    /// Ничего: проверяет стек.
    Unknown,
    /// Сумма TCP проверена и верна (или кадр не покидал хост гипервизора).
    TcpOk,
    /// Кадр с хоста гипервизора, сумма не досчитана: в поле по смещению
    /// `start + offset` сумма псевдозаголовка, данные — от `start` до конца.
    #[cfg(feature = "drv-virtio-net")]
    Partial { start: usize, offset: usize },
}

/// Кадры у карты, а завершений нет столько времени — отправка зависла.
#[cfg(any(feature = "drv-virtio-net", feature = "drv-e1000", feature = "drv-netvsc"))]
const TX_TIMEOUT_US: u64 = 5_000_000;

/// Сторож отправки: карта, которая перестала отдавать отправленные кадры,
/// иначе молчала бы до перезагрузки. Остановка машины (пауза, миграция) в
/// счёт не идёт.
#[cfg(any(feature = "drv-virtio-net", feature = "drv-e1000", feature = "drv-netvsc"))]
pub struct TxWatch {
    waiting: wsos_clock::stall::Patience,
}

#[cfg(any(feature = "drv-virtio-net", feature = "drv-e1000", feature = "drv-netvsc"))]
impl TxWatch {
    /// Счёт с этого момента: завершение пришло или у карты нет кадров.
    pub fn new() -> Self {
        Self {
            waiting: wsos_clock::stall::Patience::new(
                crate::time::uptime_us(),
                TX_TIMEOUT_US / 5,
            ),
        }
    }

    /// Пора ли сбрасывать карту. Вызывать каждый опрос, пока у неё есть кадры.
    pub fn expired(&mut self) -> bool {
        self.waiting.waited(crate::time::uptime_us()) >= TX_TIMEOUT_US
    }
}

/// Карта, поддерживаемая ядром. Одна на сеть, в `State` адаптера, поэтому
/// разница размеров вариантов не важна.
#[allow(clippy::large_enum_variant)]
pub enum Nic {
    #[cfg(feature = "drv-virtio-net")]
    Virtio(VirtioNic),
    #[cfg(feature = "drv-ena")]
    Ena(EnaNic),
    #[cfg(feature = "drv-gve")]
    Gve(crate::gve::GveNic),
    #[cfg(feature = "drv-e1000")]
    Intel(IntelNic),
    #[cfg(feature = "drv-netvsc")]
    Netvsc(NetvscNic),
}

/// Методы карты. Обёртка над вариантами [`Nic`] без `dyn`.
macro_rules! each {
    ($self:expr, $nic:ident => $body:expr) => {
        match $self {
            #[cfg(feature = "drv-virtio-net")]
            Nic::Virtio($nic) => $body,
            #[cfg(feature = "drv-ena")]
            Nic::Ena($nic) => $body,
            #[cfg(feature = "drv-gve")]
            Nic::Gve($nic) => $body,
            #[cfg(feature = "drv-e1000")]
            Nic::Intel($nic) => $body,
            #[cfg(feature = "drv-netvsc")]
            Nic::Netvsc($nic) => $body,
        }
    };
}

impl Nic {
    /// Адрес сервера времени облака, которому принадлежит карта.
    pub fn cloud_ntp(&self) -> Option<[u8; 4]> {
        match self {
            #[cfg(feature = "drv-ena")]
            Nic::Ena(_) => Some([169, 254, 169, 123]),
            #[cfg(feature = "drv-gve")]
            Nic::Gve(_) => Some([169, 254, 169, 254]),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// Есть ли линк; карта, которая о нём не сообщает, — есть.
    pub fn link_up(&self) -> bool {
        match self {
            #[cfg(feature = "drv-virtio-net")]
            Nic::Virtio(n) => n.link_up(),
            #[cfg(feature = "drv-ena")]
            Nic::Ena(n) => n.link_up(),
            #[cfg(feature = "drv-e1000")]
            Nic::Intel(n) => n.link_up(),
            #[cfg(feature = "drv-netvsc")]
            Nic::Netvsc(n) => n.link_up(),
            #[allow(unreachable_patterns)]
            _ => true,
        }
    }

    pub fn mac(&self) -> [u8; 6] {
        each!(self, n => n.mac())
    }

    /// Досчитывает ли карта контрольные суммы TCP и для IPv6.
    pub fn offload6(&self) -> bool {
        match self {
            // Флаг virtio-net задаёт только смещения: версия IP ему не важна.
            #[cfg(feature = "drv-virtio-net")]
            Nic::Virtio(n) => n.offload().0,
            #[cfg(feature = "drv-ena")]
            Nic::Ena(n) => n.offload6(),
            #[cfg(feature = "drv-gve")]
            Nic::Gve(n) => n.offload().0,
            #[cfg(feature = "drv-e1000")]
            Nic::Intel(_) => false,
            #[cfg(feature = "drv-netvsc")]
            Nic::Netvsc(n) => n.offload6(),
        }
    }

    /// Режет ли карта TCP по IPv6 (только вместе с IPv4: [`Nic::offload`]).
    pub fn segments_v6(&self) -> bool {
        match self {
            #[cfg(feature = "drv-virtio-net")]
            Nic::Virtio(n) => n.segments_v6(),
            #[cfg(feature = "drv-ena")]
            Nic::Ena(n) => n.segments_v6(),
            // DQO cuts a frame without looking at the IP version.
            #[cfg(feature = "drv-gve")]
            Nic::Gve(n) => n.offload().1,
            #[allow(unreachable_patterns)]
            _ => false,
        }
    }

    /// Согласованная разгрузка: контрольные суммы TCP (IPv4), разрезание TCPv4.
    pub fn offload(&self) -> (bool, bool) {
        each!(self, n => n.offload())
    }

    /// MTU (IP, без заголовка Ethernet); не меняется после открытия.
    pub fn mtu(&self) -> usize {
        each!(self, n => n.mtu())
    }

    /// Сколько байт перед кадром в буфере отправки занимает карта.
    pub fn tx_headroom(&self) -> usize {
        each!(self, n => n.tx_headroom())
    }

    /// Карта принимает в память драйвера, а `rx_finish` копирует кадр оттуда:
    /// буфер из `rx_post` ей не нужен.
    pub fn rx_copies(&self) -> bool {
        match self {
            #[cfg(feature = "drv-gve")]
            Nic::Gve(_) => true,
            #[allow(unreachable_patterns)]
            _ => false,
        }
    }

    /// Сколько буферов приёма давать карте.
    pub fn rx_count(&self) -> usize {
        match self {
            #[cfg(feature = "drv-gve")]
            Nic::Gve(n) => n.rx_count(),
            #[cfg(feature = "drv-ena")]
            Nic::Ena(n) => {
                // Отправители издалека присылают свои окна целиком одной пачкой,
                // а карта теряет то, чему нет буфера. Но не больше 1/256
                // памяти: при кадрах в 9 КиБ полное кольцо — это 9 МиБ.
                let share = crate::memory::usage().0 / 256 / (n.mtu() as u64 + 256);
                (share as usize).min(n.rx_most()).max(super::QUEUE_SIZE)
            }
            #[allow(unreachable_patterns)]
            _ => super::QUEUE_SIZE,
        }
    }

    /// Выкладывает буфер приёма `index`.
    ///
    /// # Safety
    /// `buf` не используется, пока `rx_next` не вернёт `index`.
    pub unsafe fn rx_post(&mut self, index: usize, buf: &mut [u8]) {
        // SAFETY: условие передаётся вызывающему.
        each!(self, n => unsafe { n.rx_post(index, buf) })
    }

    /// Есть принятый кадр.
    pub fn rx_ready(&self) -> bool {
        each!(self, n => n.rx_ready())
    }

    /// Индекс буфера со следующим принятым кадром; затем — `rx_finish`.
    pub fn rx_next(&mut self) -> Option<usize> {
        each!(self, n => n.rx_next())
    }

    /// Завершает приём в буфер `index`: границы кадра в буфере (начало, длина).
    ///
    /// # Safety
    /// `buf` — тот же буфер, что был передан в `rx_post` с этим индексом.
    pub unsafe fn rx_finish(&mut self, index: usize, buf: &mut [u8]) -> (usize, usize) {
        // SAFETY: условие передаётся вызывающему.
        each!(self, n => unsafe { n.rx_finish(index, buf) })
    }

    /// Может ли кадр занять несколько буферов приёма ([`Self::rx_parts`]).
    pub fn rx_merges(&self) -> bool {
        match self {
            #[cfg(feature = "drv-virtio-net")]
            Nic::Virtio(n) => n.rx_merges(),
            #[allow(unreachable_patterns)]
            _ => false,
        }
    }

    /// Сколько буферов занял кадр, отданный последним `rx_finish`; `buf` — его
    /// первый буфер целиком. Остальные — следующие `rx_next`, каждый с
    /// [`Self::rx_finish_part`].
    pub fn rx_parts(&self, buf: &[u8]) -> usize {
        match self {
            #[cfg(feature = "drv-virtio-net")]
            Nic::Virtio(n) => n.rx_parts(buf),
            #[allow(unreachable_patterns)]
            _ => {
                let _ = buf;
                1
            }
        }
    }

    /// Завершает приём продолжения кадра: байт в буфере `buf`, с его начала.
    /// `None` — кадр негодный.
    ///
    /// # Safety
    /// `buf` — тот же буфер, что был передан в `rx_post` с индексом, который
    /// вернул последний `rx_next`.
    pub unsafe fn rx_finish_part(&mut self, buf: &mut [u8]) -> Option<usize> {
        match self {
            #[cfg(feature = "drv-virtio-net")]
            // SAFETY: условие передаётся вызывающему.
            Nic::Virtio(n) => unsafe { n.rx_finish_part(buf) },
            #[allow(unreachable_patterns)]
            _ => {
                let _ = buf;
                None
            }
        }
    }

    /// Карта не отдала все буферы кадра.
    pub fn rx_incomplete(&mut self) {
        match self {
            #[cfg(feature = "drv-virtio-net")]
            Nic::Virtio(n) => n.rx_incomplete(),
            #[allow(unreachable_patterns)]
            _ => {}
        }
    }

    /// Вывод карты о кадре, отданном последним `rx_finish`; `buf` — тот же
    /// буфер целиком.
    pub fn rx_checksum(&self, buf: &[u8]) -> RxChecksum {
        match self {
            #[cfg(feature = "drv-virtio-net")]
            Nic::Virtio(n) => n.rx_checksum(buf),
            #[cfg(feature = "drv-ena")]
            Nic::Ena(n) => n.rx_checksum(),
            #[cfg(feature = "drv-gve")]
            Nic::Gve(n) => n.rx_checksum(),
            #[cfg(feature = "drv-netvsc")]
            Nic::Netvsc(n) => n.rx_checksum(),
            #[allow(unreachable_patterns)]
            _ => RxChecksum::Unknown,
        }
    }

    /// Кадр может разбудить CPU 0 прерыванием ([`Self::arm_wakeup`]). Без
    /// этого под нагрузкой он вместо сна опрашивает очередь.
    pub fn wakes(&self) -> bool {
        match self {
            #[cfg(feature = "drv-virtio-net")]
            Nic::Virtio(n) => n.wakes(),
            #[cfg(feature = "drv-e1000")]
            Nic::Intel(n) => n.wakes(),
            #[cfg(feature = "drv-netvsc")]
            Nic::Netvsc(n) => n.wakes(),
            #[cfg(feature = "drv-gve")]
            Nic::Gve(n) => n.wakes(),
            #[allow(unreachable_patterns)]
            _ => false,
        }
    }

    /// CPU 0 засыпает: прерывание о принятом кадре (с `tx` — и об
    /// отправленном). Пришедшее раньше видно в очередях. У gVNIC прерывания
    /// включены всегда.
    pub fn arm_wakeup(&mut self, tx: bool) {
        match self {
            #[cfg(feature = "drv-virtio-net")]
            Nic::Virtio(n) => n.arm_wakeup(tx),
            #[cfg(feature = "drv-e1000")]
            Nic::Intel(n) => n.arm_wakeup(tx),
            #[cfg(feature = "drv-netvsc")]
            Nic::Netvsc(n) => n.arm_wakeup(tx),
            #[allow(unreachable_patterns)]
            _ => {
                let _ = tx;
            }
        }
    }

    /// CPU 0 проснулся: дальше опрос.
    pub fn disarm_wakeup(&mut self) {
        match self {
            #[cfg(feature = "drv-virtio-net")]
            Nic::Virtio(n) => n.disarm_wakeup(),
            #[cfg(feature = "drv-e1000")]
            Nic::Intel(n) => n.disarm_wakeup(),
            #[allow(unreachable_patterns)]
            _ => {}
        }
    }

    /// Место в очереди отправки есть.
    pub fn can_send(&self) -> bool {
        each!(self, n => n.can_send())
    }

    /// Ставит на отправку буфер `index`: `buf[..tx_headroom]` — место карты,
    /// дальше кадр. `false` — очередь не приняла кадр, буфер свободен.
    ///
    /// # Safety
    /// `buf` не используется, пока `tx_next` не вернёт `index`.
    pub unsafe fn tx_post(
        &mut self,
        index: usize,
        buf: &mut [u8],
        offload: Option<TxOffload>,
    ) -> bool {
        // SAFETY: условие передаётся вызывающему.
        each!(self, n => unsafe { n.tx_post(index, buf, offload) })
    }

    /// Устройство завершило отправку (без её забора).
    pub fn tx_done_ready(&mut self) -> bool {
        each!(self, n => n.tx_done_ready())
    }

    /// Индекс буфера завершённой отправки; затем — `tx_finish`.
    pub fn tx_next(&mut self) -> Option<usize> {
        each!(self, n => n.tx_next())
    }

    /// Завершает отправку буфера `index`.
    ///
    /// # Safety
    /// `buf` — тот же буфер, что был передан в `tx_post` с этим индексом.
    pub unsafe fn tx_finish(&mut self, index: usize, buf: &[u8]) -> bool {
        // SAFETY: условие передаётся вызывающему.
        each!(self, n => unsafe { n.tx_finish(index, buf) })
    }

    /// С каких пор карта не работает (сброс, отказ), мкс.
    pub fn down_since(&self) -> Option<u64> {
        each!(self, n => n.down_since())
    }

    /// Конец опроса сети: сообщить устройству поставленное (звонки пачкой).
    pub fn flush(&mut self) {
        each!(self, n => n.flush())
    }
}
