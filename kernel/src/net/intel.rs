//! Драйвер сетевых карт Intel семейств e1000, e1000e и igb (фича
//! `drv-e1000`): эмуляция QEMU (`-device e1000`, `e1000e`, `igb`), VMware и
//! VirtualBox (Intel PRO/1000) и серверные контроллеры igb (I210, I350,
//! 82576).
//!
//! Одна очередь приёма и одна отправки, дескрипторы по 16 байт: обычные
//! (legacy), у igb — расширенные (эмуляция igb в QEMU обычных не знает);
//! ядро опрашивает кольца, как у virtio-net, а прерывание (MSI) только будит
//! спящее CPU 0 — у e1000e и igb; у e1000 его нет. Без разгрузки: контрольные суммы считает стек. Кадр — в одном буфере 2 КиБ
//! (MTU 1500, длинные кадры карта не принимает).
//!
//! Регистры — по Intel 8254x/82574 Software Developer's Manual и 82576/I210
//! datasheet. У igb регистры очереди 0 другие (0xC000/0xE000 вместо
//! 0x2800/0x3800), очередь включается битом RXDCTL/TXDCTL.ENABLE, а размер
//! буфера и тип дескриптора приёма задаёт SRRCTL.
//!
//! Контроллеры I217/I218/I219 (e1000e на PCH) требуют своей инициализации
//! PHY и сюда не входят.

use super::nic::{TxOffload, TxWatch};
use crate::{memory, time};
use alloc::collections::VecDeque;
use virtio_drivers::transport::pci::bus::{Command, DeviceFunction, PciRoot};

use super::intel_ids::{Family, family};

mod reg {
    pub const CTRL: usize = 0x0000;
    pub const STATUS: usize = 0x0008;
    pub const EERD: usize = 0x0014;
    pub const MDIC: usize = 0x0020;
    pub const ICR: usize = 0x00C0;
    pub const ICS: usize = 0x00C8;
    pub const IMS: usize = 0x00D0;
    pub const IMC: usize = 0x00D8;
    pub const RCTL: usize = 0x0100;
    pub const TCTL: usize = 0x0400;
    pub const TIPG: usize = 0x0410;
    pub const MTA: usize = 0x5200;
    pub const RAL0: usize = 0x5400;
    pub const RAH0: usize = 0x5404;

    pub const CTRL_ASDE: u32 = 1 << 5;
    pub const CTRL_SLU: u32 = 1 << 6;
    pub const CTRL_RST: u32 = 1 << 26;
    pub const STATUS_LU: u32 = 1 << 1;
    pub const MDIC_WRITE: u32 = 1 << 26;
    pub const MDIC_READY: u32 = 1 << 28;
    pub const MDIC_ERROR: u32 = 1 << 30;
    /// Адрес внутреннего PHY на шине MDIO.
    pub const PHY_ADDR: u32 = 1;
    /// Регистр управления PHY (BMCR): автосогласование и его перезапуск.
    pub const PHY_BMCR: u32 = 0;
    pub const BMCR_RESTART_AUTONEG: u16 = (1 << 12) | (1 << 9) | (1 << 8) | (1 << 6);

    /// Причины прерываний: кадр отправлен, мало дескрипторов приёма, кадр
    /// принят.
    pub const INT_TX: u32 = 1 << 0;
    pub const INT_RX: u32 = (1 << 4) | (1 << 7);

    pub const RCTL_EN: u32 = 1 << 1;
    /// Принимать все групповые кадры: на них держится NDP (IPv6).
    pub const RCTL_MPE: u32 = 1 << 4;
    pub const RCTL_BAM: u32 = 1 << 15;
    pub const RCTL_SECRC: u32 = 1 << 26;
    pub const TCTL_EN: u32 = 1 << 1;
    pub const TCTL_PSP: u32 = 1 << 3;
    /// Порог коллизий и расстояние (полудуплекс), значения из руководства.
    pub const TCTL_CT: u32 = 0x0F << 4;
    pub const TCTL_COLD: u32 = 0x3F << 12;
    pub const RAH_AV: u32 = 1 << 31;
    /// RXDCTL/TXDCTL (igb): очередь включена.
    pub const QUEUE_ENABLE: u32 = 1 << 25;
    /// SRRCTL (igb): «отбрасывать при нехватке дескрипторов».
    pub const SRRCTL_DROP_EN: u32 = 1 << 31;
    /// SRRCTL.DESCTYPE: расширенный дескриптор, один буфер.
    pub const SRRCTL_ADV_ONEBUF: u32 = 1 << 25;
}

/// Регистры очереди 0: база, длина, голова, хвост, управление.
struct QueueRegs {
    bal: usize,
    bah: usize,
    len: usize,
    head: usize,
    tail: usize,
    ctl: usize,
}

const RX_E1000: QueueRegs = QueueRegs {
    bal: 0x2800,
    bah: 0x2804,
    len: 0x2808,
    head: 0x2810,
    tail: 0x2818,
    ctl: 0x2828,
};
const TX_E1000: QueueRegs = QueueRegs {
    bal: 0x3800,
    bah: 0x3804,
    len: 0x3808,
    head: 0x3810,
    tail: 0x3818,
    ctl: 0x3828,
};
const RX_IGB: QueueRegs = QueueRegs {
    bal: 0xC000,
    bah: 0xC004,
    len: 0xC008,
    head: 0xC010,
    tail: 0xC018,
    ctl: 0xC028,
};
const TX_IGB: QueueRegs = QueueRegs {
    bal: 0xE000,
    bah: 0xE004,
    len: 0xE008,
    head: 0xE010,
    tail: 0xE018,
    ctl: 0xE028,
};
const SRRCTL_IGB: usize = 0xC00C;

/// Дескрипторов в кольце: больше очереди адаптера (`QUEUE_SIZE`, 256), так
/// как выкладывается не больше N-1; кратно 8 (128 байт).
const RING: usize = 512;
/// Страниц под кольцо.
const RING_PAGES: u64 = (RING * 16 / 4096) as u64;
/// Размер буфера приёма, который знает карта (RCTL.BSIZE = 00 и SRRCTL = 2 КиБ).
const RX_BUF: usize = 2048;

// Обычный дескриптор приёма: адрес, длина, контрольная сумма, статус, ошибки, special.
const RX_DD: u8 = 1 << 0;
const RX_EOP: u8 = 1 << 1;
// Обычный дескриптор отправки: адрес, длина, CSO, команда, статус, CSS, special.
const TX_EOP: u8 = 1 << 0;
const TX_IFCS: u8 = 1 << 1;
const TX_RS: u8 = 1 << 3;
const TX_DD: u8 = 1 << 0;
// Расширенный дескриптор отправки igb.
const ADV_DTYP_DATA: u32 = 0b0011 << 20;
const ADV_DEXT: u32 = 1 << 29;

pub struct IntelNic {
    mmio: u64,
    family: Family,
    mac: [u8; 6],
    rx_ring: u64,
    tx_ring: u64,
    rx_regs: &'static QueueRegs,
    tx_regs: &'static QueueRegs,
    /// Слот кольца → индекс буфера адаптера.
    rx_index: [usize; RING],
    /// Физический адрес того же буфера: карта затирает его в дескрипторе.
    rx_phys: [u64; RING],
    tx_index: [usize; RING],
    /// Следующий слот для выкладки и для забора.
    rx_tail: usize,
    rx_next: usize,
    tx_tail: usize,
    tx_clean: usize,
    /// Хвост отправки, ещё не сообщённый карте (звонок пачкой в `flush`).
    tx_pending: bool,
    /// Прерывание карты доходит до CPU 0.
    wakes: bool,
    /// Слот, снятый `rx_next`, ждёт `rx_finish`.
    rx_taken: Option<usize>,
    /// Карта отдавала кадры с прошлого опроса.
    tx_moved: bool,
    tx_watch: TxWatch,
    /// Буферы отправки, забранные у сброшенной карты.
    tx_orphans: VecDeque<usize>,
    down: Option<Down>,
    next_test_stop_us: u64,
}

/// Карта в сбросе: он идёт по шагу за опрос, ждать на месте — держать CPU 0
/// десятки миллисекунд.
struct Down {
    since_us: u64,
    step: Step,
    /// Не раньше этого момента.
    next_us: u64,
}

#[derive(Clone, Copy)]
enum Step {
    Reset,
    /// Сброс снимется сам; дольше срока — карта не отвечает.
    Wait { deadline: u64 },
    /// Карта перечитала EEPROM.
    Start,
}

/// Сколько карта доделывает обмен с памятью до сброса, выполняет сброс и
/// перечитывает EEPROM (до 10 мс у 8254x).
const QUIET_US: u64 = 10_000;
const RESET_HOLD_US: u64 = 1_000;
const RESET_TIMEOUT_US: u64 = 100_000;
const EEPROM_US: u64 = 10_000;
/// Пауза перед новой попыткой, если карта не вышла из сброса.
const RETRY_US: u64 = 5_000_000;

/// Сборка с `WSOS_INTEL_FAULT_TEST=1` (`tools/test-e1000.sh`): через столько
/// микросекунд после старта и дальше карта перестаёт отправлять.
const STOP_TEST_US: u64 = 15_000_000;
const STOP_TEST: bool = option_env!("WSOS_INTEL_FAULT_TEST").is_some();

impl IntelNic {
    pub fn open(df: DeviceFunction, device: u16) -> Result<IntelNic, &'static str> {
        let (family, model) = family(device).ok_or("unsupported Intel network card")?;
        let mut root = PciRoot::new(crate::pci::PortCam);
        log!(
            "net",
            "Intel {model} ({family:?}) at {:02x}:{:02x}.{}",
            df.bus,
            df.device,
            df.function
        );
        root.set_command(df, Command::MEMORY_SPACE | Command::BUS_MASTER);
        let (bar, size) = root
            .bar_info(df, 0)
            .ok()
            .flatten()
            .and_then(|b| b.memory_address_size())
            .ok_or("Intel NIC: BAR0 is not a memory BAR")?;
        if bar == 0 {
            return Err("Intel NIC: BAR0 is not assigned");
        }
        // Регистры занимают 128 КиБ: дальше меньшего BAR — уже чужие.
        if size < 0x20000 {
            return Err("Intel NIC: BAR0 is too small");
        }
        let mmio = memory::map_mmio(bar, size);
        let rx_ring = memory::alloc_frames(RING_PAGES).ok_or("no DMA memory for the RX ring")?;
        let tx_ring = memory::alloc_frames(RING_PAGES).ok_or("no DMA memory for the TX ring")?;
        let (rx_regs, tx_regs) = if family == Family::Igb {
            (&RX_IGB, &TX_IGB)
        } else {
            (&RX_E1000, &TX_E1000)
        };
        let mut nic = IntelNic {
            mmio,
            family,
            mac: [0; 6],
            rx_ring,
            tx_ring,
            rx_regs,
            tx_regs,
            rx_index: [0; RING],
            rx_phys: [0; RING],
            tx_index: [0; RING],
            rx_tail: 0,
            rx_next: 0,
            tx_tail: 0,
            tx_clean: 0,
            tx_pending: false,
            wakes: false,
            rx_taken: None,
            tx_moved: false,
            tx_watch: TxWatch::new(),
            tx_orphans: VecDeque::with_capacity(RING),
            down: None,
            next_test_stop_us: time::uptime_us() + STOP_TEST_US,
        };
        nic.reset()?;
        nic.mac = nic
            .read_mac()
            .ok_or("Intel NIC: no MAC address in RAL0/RAH0 or EEPROM")?;
        nic.setup_rx();
        nic.setup_tx();
        nic.wait_link();
        nic.wakes = nic.setup_interrupt(&root, df);
        log!(
            "net",
            "receive: {}",
            if nic.wakes { "polling, MSI wakes an idle CPU" } else { "polling, an idle CPU wakes on the timer tick" }
        );
        Ok(nic)
    }

    /// Прерывание для сна CPU 0. `false` — MSI нет или пробное не пришло: с
    /// неверным ответом кадр ждал бы конца сна. Прерывания процессора ещё
    /// запрещены, поэтому пробное видно в APIC.
    fn setup_interrupt(&self, root: &PciRoot<crate::pci::PortCam>, df: DeviceFunction) -> bool {
        let vector = crate::apic::NET_VECTOR;
        // У 8254x MSI нет или оно с ошибками (Linux его тоже не включает).
        if self.family == Family::E1000 {
            return false;
        }
        let Some(address) = crate::apic::msi_address_for(crate::apic::id()) else {
            return false;
        };
        if !crate::pci::enable_msi(root, df, address, vector) {
            return false;
        }
        self.arm(reg::INT_RX);
        self.write(reg::ICS, reg::INT_RX);
        let deadline = crate::time::uptime_us() + 10_000;
        while !crate::apic::pending(vector) && crate::time::uptime_us() < deadline {
            crate::time::spin_us(10);
        }
        self.write(reg::IMC, u32::MAX);
        crate::apic::pending(vector)
    }

    /// Прежние причины снимаются чтением: их кадры уже видны в кольцах, а
    /// пришедшие после него вызовут прерывание.
    fn arm(&self, causes: u32) {
        let _ = self.read(reg::ICR);
        self.write(reg::IMS, causes);
    }

    /// Карта в сбросе не разбудит: её поднимает опрос по времени.
    pub fn wakes(&self) -> bool {
        self.wakes && self.down.is_none()
    }

    /// Прерывание о следующем принятом кадре, а с `tx` — и об отправленном.
    pub fn arm_wakeup(&mut self, tx: bool) {
        if self.wakes() {
            self.arm(if tx { reg::INT_RX | reg::INT_TX } else { reg::INT_RX });
        }
    }

    pub fn disarm_wakeup(&mut self) {
        if self.wakes() {
            self.write(reg::IMC, u32::MAX);
        }
    }

    fn read(&self, offset: usize) -> u32 {
        // SAFETY: регистры карты в отображении BAR0.
        unsafe { ((self.mmio + offset as u64) as *const u32).read_volatile() }
    }

    fn write(&self, offset: usize, value: u32) {
        // SAFETY: см. read.
        unsafe { ((self.mmio + offset as u64) as *mut u32).write_volatile(value) }
    }

    fn reset(&mut self) -> Result<(), &'static str> {
        self.quiet();
        crate::time::spin_us(QUIET_US);
        self.write(reg::CTRL, self.read(reg::CTRL) | reg::CTRL_RST);
        crate::time::spin_us(RESET_HOLD_US);
        let deadline = crate::time::uptime_us() + RESET_TIMEOUT_US;
        while self.read(reg::CTRL) & reg::CTRL_RST != 0 {
            if crate::time::uptime_us() > deadline {
                return Err("Intel NIC: reset did not complete");
            }
            crate::time::spin_us(100);
        }
        crate::time::spin_us(EEPROM_US);
        self.after_reset();
        Ok(())
    }

    /// Прерывания, приём и отправка выключены.
    fn quiet(&self) {
        self.write(reg::IMC, u32::MAX);
        self.write(reg::RCTL, 0);
        self.write(reg::TCTL, reg::TCTL_PSP);
    }

    /// Карта вышла из сброса: поднять канал.
    fn after_reset(&self) {
        self.write(reg::IMC, u32::MAX);
        let _ = self.read(reg::ICR);
        let mut ctrl = self.read(reg::CTRL) | reg::CTRL_SLU;
        if self.family != Family::Igb {
            ctrl |= reg::CTRL_ASDE;
        }
        self.write(reg::CTRL, ctrl);
        // Перезапуск автосогласования PHY: после сброса igb (и эмуляция в
        // QEMU) поднимает канал только по нему.
        if !self.phy_write(reg::PHY_BMCR, reg::BMCR_RESTART_AUTONEG) {
            log!("net", "WARNING: Intel NIC: PHY write through MDIC failed");
        }
    }

    /// Сбрасывает карту: дальше шаги делает [`Self::recover`].
    fn fault(&mut self, what: &str) {
        log!("net", "Intel NIC: {what}, resetting the card");
        self.quiet();
        let now = time::uptime_us();
        self.down = Some(Down {
            since_us: now,
            step: Step::Reset,
            next_us: now + QUIET_US,
        });
    }

    /// Шаг сброса, если его время пришло.
    fn recover(&mut self) {
        let Some(down) = &self.down else { return };
        let (now, since_us) = (time::uptime_us(), down.since_us);
        if now < down.next_us {
            return;
        }
        let (step, pause) = match down.step {
            Step::Reset => {
                self.write(reg::CTRL, self.read(reg::CTRL) | reg::CTRL_RST);
                let deadline = now + RESET_TIMEOUT_US;
                (Step::Wait { deadline }, RESET_HOLD_US)
            }
            Step::Wait { .. } if self.read(reg::CTRL) & reg::CTRL_RST == 0 => {
                (Step::Start, EEPROM_US)
            }
            Step::Wait { deadline } if now < deadline => return,
            Step::Wait { .. } => {
                log!("net", "ERROR: Intel NIC: reset did not complete");
                (Step::Reset, RETRY_US)
            }
            Step::Start => {
                self.after_reset();
                self.write_mac(self.mac);
                self.reclaim();
                self.down = None;
                self.tx_watch = TxWatch::new();
                log!("net", "Intel NIC: up again after {} ms", (now - since_us) / 1000);
                return;
            }
        };
        self.down = Some(Down {
            since_us,
            step,
            next_us: now + pause,
        });
    }

    /// Кольца заново: сброшенная карта памяти больше не трогает. Буферы
    /// приёма — снова ей, буферы отправки — адаптеру.
    fn reclaim(&mut self) {
        while self.tx_clean != self.tx_tail {
            self.tx_orphans.push_back(self.tx_index[self.tx_clean]);
            self.tx_clean = (self.tx_clean + 1) % RING;
        }
        (self.tx_clean, self.tx_tail, self.tx_pending) = (0, 0, false);
        let posted = (self.rx_tail + RING - self.rx_next) % RING;
        self.rx_index.rotate_left(self.rx_next);
        self.rx_phys.rotate_left(self.rx_next);
        (self.rx_next, self.rx_tail) = (0, posted);
        self.setup_rx();
        self.setup_tx();
        for slot in 0..posted {
            self.describe_rx(slot);
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        self.write(self.rx_regs.tail, self.rx_tail as u32);
    }

    /// Запись регистра PHY через MDIC.
    fn phy_write(&self, register: u32, value: u16) -> bool {
        self.write(
            reg::MDIC,
            u32::from(value) | (register << 16) | (reg::PHY_ADDR << 21) | reg::MDIC_WRITE,
        );
        for _ in 0..1000 {
            let v = self.read(reg::MDIC);
            if v & reg::MDIC_READY != 0 {
                return v & reg::MDIC_ERROR == 0;
            }
            crate::time::spin_us(10);
        }
        false
    }

    /// MAC из RAL0/RAH0 (их заполняет карта из EEPROM), иначе из EEPROM.
    fn read_mac(&self) -> Option<[u8; 6]> {
        let (lo, hi) = (self.read(reg::RAL0), self.read(reg::RAH0));
        let mac = if hi & reg::RAH_AV != 0 && (lo != 0 || hi & 0xFFFF != 0) {
            let l = lo.to_le_bytes();
            let h = hi.to_le_bytes();
            [l[0], l[1], l[2], l[3], h[0], h[1]]
        } else {
            let mut mac = [0u8; 6];
            for word in 0..3 {
                let w = self.eeprom(word)?;
                mac[word * 2..word * 2 + 2].copy_from_slice(&w.to_le_bytes());
            }
            self.write_mac(mac);
            mac
        };
        (mac != [0; 6] && mac[0] & 1 == 0).then_some(mac)
    }

    /// Адрес — в фильтр приёма 0.
    fn write_mac(&self, mac: [u8; 6]) {
        self.write(
            reg::RAL0,
            u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]),
        );
        self.write(
            reg::RAH0,
            u32::from(u16::from_le_bytes([mac[4], mac[5]])) | reg::RAH_AV,
        );
    }

    /// Слово EEPROM через EERD.
    fn eeprom(&self, word: usize) -> Option<u16> {
        let (shift, done) = if self.family == Family::E1000 {
            (8, 1 << 4)
        } else {
            (2, 1 << 1)
        };
        self.write(reg::EERD, ((word as u32) << shift) | 1);
        for _ in 0..10_000 {
            let v = self.read(reg::EERD);
            if v & done != 0 {
                return Some((v >> 16) as u16);
            }
            crate::time::spin_us(10);
        }
        None
    }

    fn ring_setup(&self, q: &QueueRegs, phys: u64) {
        // SAFETY: страница кольца наша, отображена в прямом отображении.
        unsafe { core::ptr::write_bytes(memory::phys_to_virt(phys) as *mut u8, 0, RING * 16) };
        self.write(q.bal, phys as u32);
        self.write(q.bah, (phys >> 32) as u32);
        self.write(q.len, (RING * 16) as u32);
        self.write(q.head, 0);
        self.write(q.tail, 0);
    }

    fn enable_queue(&self, q: &QueueRegs) {
        if self.family != Family::Igb {
            return;
        }
        self.write(q.ctl, self.read(q.ctl) | reg::QUEUE_ENABLE);
        for _ in 0..1000 {
            if self.read(q.ctl) & reg::QUEUE_ENABLE != 0 {
                return;
            }
            crate::time::spin_us(10);
        }
        log!("net", "WARNING: Intel NIC queue did not report enabled");
    }

    fn setup_rx(&mut self) {
        for i in 0..128 {
            self.write(reg::MTA + i * 4, 0);
        }
        self.ring_setup(self.rx_regs, self.rx_ring);
        if self.family == Family::Igb {
            // Расширенные дескрипторы с одним буфером 2 КиБ (в единицах 1 КиБ).
            self.write(
                SRRCTL_IGB,
                reg::SRRCTL_DROP_EN | reg::SRRCTL_ADV_ONEBUF | (RX_BUF / 1024) as u32,
            );
        }
        self.enable_queue(self.rx_regs);
        // BSIZE = 00, BSEX = 0: буфер 2048 байт.
        self.write(
            reg::RCTL,
            reg::RCTL_EN | reg::RCTL_MPE | reg::RCTL_BAM | reg::RCTL_SECRC,
        );
    }

    fn setup_tx(&mut self) {
        self.ring_setup(self.tx_regs, self.tx_ring);
        self.enable_queue(self.tx_regs);
        let mut tctl = reg::TCTL_EN | reg::TCTL_PSP | reg::TCTL_CT;
        if self.family != Family::Igb {
            tctl |= reg::TCTL_COLD;
            // Межкадровые промежутки IEEE 802.3: IPGT 10, IPGR1 8, IPGR2 6.
            self.write(reg::TIPG, 10 | (8 << 10) | (6 << 20));
        }
        self.write(reg::TCTL, tctl);
    }

    /// С каких пор карта не работает.
    pub fn down_since(&self) -> Option<u64> {
        self.down.as_ref().map(|d| d.since_us)
    }

    /// Есть ли линк. Карта в сбросе — не обрыв сети: она вернётся сама.
    pub fn link_up(&self) -> bool {
        self.down.is_some() || self.read(reg::STATUS) & reg::STATUS_LU != 0
    }

    fn wait_link(&self) {
        let deadline = crate::time::uptime_us() + 3_000_000;
        while self.read(reg::STATUS) & reg::STATUS_LU == 0 {
            if crate::time::uptime_us() > deadline {
                log!("net", "WARNING: Intel NIC: no link after 3 s, continuing");
                return;
            }
            crate::time::spin_us(10_000);
        }
        let speed = match (self.read(reg::STATUS) >> 6) & 3 {
            0 => 10,
            1 => 100,
            _ => 1000,
        };
        log!(
            "net",
            "Intel NIC: link up, {speed} Mbit/s, MAC {:02x?}",
            self.mac
        );
    }

    /// Дескриптор `slot` кольца `ring` (16 байт).
    fn desc(ring: u64, slot: usize) -> *mut u8 {
        (memory::phys_to_virt(ring) + (slot * 16) as u64) as *mut u8
    }

    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    pub fn offload(&self) -> (bool, bool) {
        (false, false)
    }

    pub fn mtu(&self) -> usize {
        1500
    }

    pub fn tx_headroom(&self) -> usize {
        0
    }

    /// # Safety
    /// См. `Nic::rx_post`.
    pub unsafe fn rx_post(&mut self, index: usize, buf: &mut [u8]) {
        assert!(buf.len() >= RX_BUF, "RX buffer is smaller than 2 KiB");
        let phys = memory::virt_to_phys(buf.as_ptr() as u64).expect("RX buffer is not mapped");
        let slot = self.rx_tail;
        self.rx_index[slot] = index;
        self.rx_phys[slot] = phys;
        self.rx_tail = (slot + 1) % RING;
        // Карте в сбросе буфер отдаст `reclaim`.
        if self.down.is_some() {
            return;
        }
        self.describe_rx(slot);
        // Дескриптор записан до сдвига хвоста.
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        self.write(self.rx_regs.tail, self.rx_tail as u32);
    }

    /// Дескриптор буфера, который уже записан за слотом `slot`.
    fn describe_rx(&self, slot: usize) {
        let d = Self::desc(self.rx_ring, slot);
        // SAFETY: дескриптор в нашей странице кольца; карта его ещё не видит:
        // хвост сдвигается после.
        unsafe {
            (d as *mut u64).write_volatile(self.rx_phys[slot]);
            (d.add(8) as *mut u64).write_volatile(0);
        }
    }

    /// Байт статуса приёма: у обычного дескриптора — байт 12, у расширенного
    /// (igb) — младший байт двойного слова 2.
    fn rx_status_offset(&self) -> usize {
        if self.family == Family::Igb { 8 } else { 12 }
    }

    fn rx_status(&self) -> u8 {
        // SAFETY: байт статуса дескриптора; карта пишет его по DMA.
        unsafe {
            Self::desc(self.rx_ring, self.rx_next)
                .add(self.rx_status_offset())
                .read_volatile()
        }
    }

    pub fn rx_ready(&self) -> bool {
        self.down.is_none() && self.rx_next != self.rx_tail && self.rx_status() & RX_DD != 0
    }

    pub fn rx_next(&mut self) -> Option<usize> {
        if !self.rx_ready() {
            return None;
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        let slot = self.rx_next;
        self.rx_next = (slot + 1) % RING;
        self.rx_taken = Some(slot);
        Some(self.rx_index[slot])
    }

    /// # Safety
    /// См. `Nic::rx_finish`.
    pub unsafe fn rx_finish(&mut self, _index: usize, _buf: &mut [u8]) -> (usize, usize) {
        let slot = self.rx_taken.take().expect("rx_finish without rx_next");
        let d = Self::desc(self.rx_ring, slot);
        // SAFETY: дескриптор завершён картой (DD).
        let (len, status, errors) = unsafe {
            if self.family == Family::Igb {
                // Запись обратно: статус [19:0] и ошибки [31:20], затем длина.
                // Ошибки — все 12 бит: в `u8` терялись старшие, и с ними RXE
                // (ошибка CRC или данных) — битый кадр шёл в стек (аудит
                // 2026-12-16, D1).
                let word = (d.add(8) as *const u32).read_volatile();
                (
                    (d.add(12) as *const u16).read_volatile(),
                    word as u8,
                    ((word >> 20) & 0x0fff) as u16,
                )
            } else {
                (
                    (d.add(8) as *const u16).read_volatile(),
                    d.add(12).read_volatile(),
                    u16::from(d.add(13).read_volatile()),
                )
            }
        };
        // Кадр с ошибкой или не целиком в буфере — пустой: адаптер его отбросит.
        if errors != 0 || status & RX_EOP == 0 || usize::from(len) > RX_BUF {
            return (0, 0);
        }
        (0, usize::from(len))
    }

    fn tx_free(&self) -> usize {
        RING - 1 - (self.tx_tail + RING - self.tx_clean) % RING
    }

    pub fn can_send(&self) -> bool {
        self.down.is_none() && self.tx_free() > 0
    }

    /// # Safety
    /// См. `Nic::tx_post`.
    pub unsafe fn tx_post(
        &mut self,
        index: usize,
        buf: &mut [u8],
        _offload: Option<TxOffload>,
    ) -> bool {
        if !self.can_send() || buf.len() > u16::MAX as usize {
            return false;
        }
        let phys = memory::virt_to_phys(buf.as_ptr() as u64).expect("TX buffer is not mapped");
        let slot = self.tx_tail;
        let d = Self::desc(self.tx_ring, slot);
        let len = buf.len() as u32;
        // SAFETY: свободный дескриптор нашего кольца.
        unsafe {
            (d as *mut u64).write_volatile(phys);
            if self.family == Family::Igb {
                // Расширенный дескриптор данных: команда, тип, длина; длина
                // кадра в olinfo; статус (DD) — в том же байте 12.
                (d.add(8) as *mut u32).write_volatile(
                    len | ADV_DTYP_DATA | ADV_DEXT | (u32::from(TX_EOP | TX_IFCS | TX_RS) << 24),
                );
                (d.add(12) as *mut u32).write_volatile(len << 14);
            } else {
                (d.add(8) as *mut u16).write_volatile(len as u16);
                d.add(10).write_volatile(0);
                d.add(11).write_volatile(TX_EOP | TX_IFCS | TX_RS);
                (d.add(12) as *mut u32).write_volatile(0);
            }
        }
        self.tx_index[slot] = index;
        self.tx_tail = (slot + 1) % RING;
        self.tx_pending = true;
        true
    }

    fn tx_done(&self) -> bool {
        // SAFETY: байт статуса дескриптора отправки.
        self.tx_clean != self.tx_tail
            && unsafe {
                Self::desc(self.tx_ring, self.tx_clean)
                    .add(12)
                    .read_volatile()
            } & TX_DD
                != 0
    }

    pub fn tx_done_ready(&mut self) -> bool {
        !self.tx_orphans.is_empty() || self.down.is_none() && self.tx_done()
    }

    pub fn tx_next(&mut self) -> Option<usize> {
        if let Some(index) = self.tx_orphans.pop_front() {
            return Some(index);
        }
        if self.down.is_some() || !self.tx_done() {
            return None;
        }
        self.tx_moved = true;
        let slot = self.tx_clean;
        self.tx_clean = (slot + 1) % RING;
        Some(self.tx_index[slot])
    }

    /// # Safety
    /// См. `Nic::tx_finish`.
    pub unsafe fn tx_finish(&mut self, _index: usize, _buf: &[u8]) -> bool {
        true
    }

    /// Конец опроса: звонок пачкой — новый хвост отправки — и сторож
    /// отправки.
    pub fn flush(&mut self) {
        if self.down.is_some() {
            self.recover();
            return;
        }
        if STOP_TEST && time::uptime_us() >= self.next_test_stop_us {
            self.next_test_stop_us = time::uptime_us() + STOP_TEST_US;
            self.write(reg::TCTL, reg::TCTL_PSP);
        }
        if self.tx_pending {
            self.tx_pending = false;
            core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
            self.write(self.tx_regs.tail, self.tx_tail as u32);
        }
        if self.tx_clean == self.tx_tail || core::mem::take(&mut self.tx_moved) {
            self.tx_watch = TxWatch::new();
        } else if self.tx_watch.expired() {
            // Без канала кадры и должны ждать.
            if self.link_up() && !self.tx_done() {
                self.fault("no frame sent for 5 s");
            }
            self.tx_watch = TxWatch::new();
        }
    }
}
