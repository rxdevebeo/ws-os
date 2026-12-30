//! Ядро WS-OS: загрузка, память, время, сеть и HTTP-сервер.

#![no_std]
#![no_main]
#![feature(abi_x86_interrupt)]
// Доступ к `static mut` идёт через `&raw`: прямые ссылки на них запрещены в редакции 2024,
// а подсказка clippy `deref_addrof` предлагает именно их.
#![allow(clippy::deref_addrof)]
// Ядро без части драйверов (`--no-default-features`, `PLATFORM=`): ветки с
// типами заглушек `off/` (без значений) недостижимы, их переменные не
// используются, а хелперы, нужные только выключенным драйверам (MSI-X,
// назначение BAR), — мёртвый код. Полное ядро (`all-drivers`, сборка по
// умолчанию и clippy в CI) проверяется без этих послаблений.
#![cfg_attr(
    not(feature = "all-drivers"),
    allow(
        dead_code,
        unreachable_code,
        unused_variables,
        unused_mut,
        unused_assignments,
        unused_imports
    )
)]

extern crate alloc;

// Модуль с макросом log! объявляется первым, чтобы макрос был виден остальным.
#[macro_use]
mod serial;
mod about;
mod accesslog;
mod acme;
mod acpi;
#[cfg_attr(not(feature = "drv-ahci"), path = "off/ahci.rs")]
mod ahci;
mod aml;
mod apic;
mod apps;
mod arch;
mod assets;
mod audit;
mod blk;
mod boot;
mod breach;
mod bundle;
mod cache;
mod chain;
mod clock;
mod config;
mod configs;
mod console;
mod crash;
mod daily;
mod domains;
mod drivers;
mod envset;
mod executor;
mod dbstore;
mod filestore;
#[cfg_attr(not(feature = "drv-fbcon"), path = "off/fbcon.rs")]
mod fbcon;
mod firstboot;
#[cfg(feature = "drv-fbcon")]
mod font;
mod fs;
mod gateway;
mod gdt;
#[cfg(any(feature = "gve-probe", feature = "drv-gve"))]
mod gve;
mod interrupts;
#[cfg_attr(not(feature = "drv-itco"), path = "off/itco.rs")]
mod itco;
mod keys;
mod limits;
mod logfile;
mod logrotate;
mod memory;
mod memprof;
mod metrics;
mod migrate;
mod net;
mod netdiag;
mod notify;
mod out;
#[cfg_attr(not(feature = "drv-nvme"), path = "off/nvme.rs")]
mod nvme;
mod pci;
mod pci_msix;
mod profile;
mod qemu;
mod keylimits;
mod proposals;
mod quarantine;
mod readiness;
mod reclaim;
mod release;
mod request_trace;
mod respcache;
mod rng;
mod rtc;
mod rules;
mod scans;
mod schedule;
mod secrets;
mod server;
mod signals;
mod site;
mod smp;
mod ssh;
mod stack;
mod storage;
mod state;
mod status;
mod steal;
mod swap;
mod sync;
mod time;
mod timer;
mod tls;
mod tpm;
mod tripwire;
mod tuning;
mod user;
mod vault;
mod vaultkey;
mod virtio;
#[cfg(feature = "vmbus")]
mod azure;
#[cfg(feature = "vmbus")]
mod hyperv_ic;
#[cfg(feature = "vmbus")]
mod vmbus;
mod vmgenid;
#[cfg(feature = "vpci-test")]
mod vpci;
mod volume;
mod watchdog;

use alloc::vec::Vec;
use bootloader_api::config::Mapping;
use bootloader_api::{BootInfo, BootloaderConfig, entry_point};

/// Стек ядра. Отладочная сборка опрашивает вложенные футуры picoserve и FAT с
/// большими кадрами; 256 КиБ не хватило. Пик виден в счётчике `stack_peak`.
const KERNEL_STACK_SIZE: u64 = 1024 * 1024;

pub static BOOTLOADER_CONFIG: BootloaderConfig = {
    let mut config = BootloaderConfig::new_default();
    // Вся физическая память отображается по смещению: так ядро обращается
    // к DMA-буферам и MMIO без обхода таблиц страниц.
    config.mappings.physical_memory = Some(Mapping::Dynamic);
    // Всё, что размещает загрузчик (ядро, стек, отображение памяти, ramdisk,
    // кадровый буфер), — в верхней половине адресов. Нижняя половина отдана
    // программам пользователя, как в Linux (слой совместимости, Bun).
    config.mappings.dynamic_range_start = Some(0xffff_8000_0000_0000);
    // Последние 512 ГиБ — никому: конец области там был бы нулём.
    config.mappings.dynamic_range_end = Some(memory::KERNEL_HALF_END - 1);
    // KASLR: каждая область — в случайной записи таблицы 4-го уровня и по
    // случайному смещению в ней. Ядро собрано перемещаемым (ET_DYN).
    config.mappings.aslr = true;
    config.kernel_stack_size = KERNEL_STACK_SIZE;
    config
};

entry_point!(kernel_main, config = &BOOTLOADER_CONFIG);

fn kernel_main(boot_info: &'static mut BootInfo) -> ! {
    x86_64::instructions::interrupts::disable();
    stack::init(boot_info.kernel_stack_bottom, boot_info.kernel_stack_len);
    serial::init();
    if let Some(framebuffer) = boot_info.framebuffer.take() {
        chain::remember_screen(&framebuffer);
        fbcon::init(framebuffer);
    }
    log!("boot", "kernel_main: WS-OS {} commit {}", about::VERSION, about::COMMIT);

    gdt::init();
    interrupts::init();
    log!("cpu", "GDT, TSS and IDT loaded");
    memory::remember_base(boot_info.kernel_image_offset);

    #[cfg(feature = "gve-probe")]
    if cfg!(feature = "gve-probe") {
        memory::init(boot_info);
        gve::run();
    }

    chain::remember(boot_info);
    let ramdisk = boot_info
        .ramdisk_addr
        .into_option()
        .map(|addr| (addr, boot_info.ramdisk_len));
    // Память — до часов: таблицы ACPI (таймеры для калибровки без PIT) и часы
    // KVM читаются через отображение физической памяти.
    memory::init(boot_info);
    acpi::init(boot_info.rsdp_addr.into_option());
    time::init();
    acpi::start();
    clock::init();
    memory::prefill_kernel_half();
    // Стеки прерываний CPU 0 — под защитные страницы, как только есть окно.
    gdt::guard_bsp_stacks();
    // Учёт отнятого гипервизором времени — до других ядер (они включают свой).
    steal::init();
    // До остальных ядер: их TLB ещё пусты.
    match memory::protect_kernel_image(boot_info) {
        Ok(p) => log!(
            "mem",
            "kernel image read-only in the physical mapping too: {} pages, {} 2 MiB pages split",
            p.pages,
            p.split
        ),
        Err(why) => log!("mem", "WARNING: kernel image stays writable in the physical mapping: {why}"),
    }
    #[cfg(feature = "wp-test")]
    {
        let code = kernel_main as *const () as u64;
        let phys = memory::virt_to_phys(code).expect("kernel code is mapped");
        let alias = memory::phys_to_virt(phys);
        log!("test", "wp-test: writing to kernel code {code:#x} through the physical mapping {alias:#x}");
        // SAFETY: намеренная запись в код ядра по второму адресу: ожидается
        // отказ страницы (защита записи), до неё дело не доходит.
        unsafe { core::ptr::write_volatile(alias as *mut u8, 0xcc) };
        log!("test", "FAIL wp-test: the write went through");
    }
    user::init();
    apic::init();
    #[cfg(feature = "heap-irq-test")]
    {
        log!("test", "heap-irq-test: allocating inside the kick interrupt");
        apic::send_ipi(apic::id(), apic::KICK_VECTOR);
        // Прерывания до исполнителя выключены: разрешить на один `hlt`
        // (IPI уже ждёт), затем выключить снова.
        x86_64::instructions::interrupts::enable_and_hlt();
        x86_64::instructions::interrupts::disable();
    }
    #[cfg(feature = "heap-reclaim-test")]
    if memory::heap_growth_for_test() {
        log!("test", "heap-reclaim-test: the heap grew and gave everything back");
    } else {
        log!("test", "FAIL heap-reclaim-test: the heap did not grow or kept memory");
    }
    #[cfg(feature = "heap-reclaim-test")]
    if memory::heap_reclaim_for_test() {
        log!("test", "heap-reclaim-test: a full heap got a block back from the class lists");
    } else {
        log!("test", "FAIL heap-reclaim-test: the block stayed in the class list");
    }
    #[cfg(feature = "heap-reclaim-test")]
    if memory::window_tables_for_test() {
        log!("test", "heap-reclaim-test: the window returned every frame");
    } else {
        log!("test", "FAIL heap-reclaim-test: the window lost frames");
    }
    profile::init();
    user::speculation::init();
    user::speculation::self_test();
    // До растяжек: гипервизор пишет в страницу кода для своих вызовов.
    #[cfg(feature = "vmbus")]
    vmbus::init();
    tripwire::arm();
    smp::start();
    #[cfg(feature = "guard-test")]
    {
        let addr = smp::guard_probe().expect("guard-test needs a second CPU (SMP=2)");
        log!("test", "guard-test: writing below the kernel stack of CPU 1 at {addr:#x}");
        // SAFETY: намеренная запись в защитную страницу: ожидается отказ
        // страницы, до неё дело не доходит.
        unsafe { core::ptr::write_volatile(addr as *mut u64, 0) };
        log!("test", "FAIL guard-test: the write went through");
    }

    self_test();
    // Какие драйверы собраны и какие устройства остались без них.
    drivers::report();
    itco::init();
    tpm::init();

    #[cfg(feature = "fault-test")]
    {
        log!("test", "triggering page fault");
        // SAFETY: намеренное чтение неотображённого адреса для проверки обработчика.
        unsafe { core::ptr::read_volatile(0xdead_beef_000 as *const u64) };
    }

    #[cfg(feature = "log-fault-test")]
    serial::fault_test();

    if cfg!(feature = "panic-test") {
        panic!("panic-test: deliberate kernel panic");
    }

    #[cfg(feature = "storvsc-test")]
    blk::storvsc::test::run();
    #[cfg(feature = "disk-cancel-test")]
    blk::cancel_test::run();

    log!("boot", "stage 1 complete");
    #[cfg(feature = "nvme-test")]
    qemu::exit(if nvme::smoke_test() {
        qemu::ExitCode::Success
    } else {
        qemu::ExitCode::Failure
    });
    // Автотест этапа 1 завершается здесь, до сети.
    #[cfg(all(feature = "qemu-exit", not(feature = "nvme-test")))]
    {
        memory::check_wx();
        qemu::exit(qemu::ExitCode::Success);
    }

    // Генератор — до сети: от него секрет начальных номеров TCP и зерно smoltcp.
    rng::init(rng::virtio_seed());
    request_trace::init();
    // Манифест — до сети: в нём может быть статический адрес.
    let ramdisk = bundle::split(ramdisk);
    secrets::init(ramdisk.secrets);
    let [
        nvme_data,
        nvme_releases,
        nvme_site,
        nvme_mirror,
        nvme_release_mirror,
        nvme_files,
        nvme_db,
    ] = nvme::select_boot_disks();
    #[cfg(feature = "nvme-hardware-irq-test")]
    nvme::set_user_irq_disk(&nvme_data, &nvme_mirror);
    // Метка на выбранном диске до чтения слотов, запуска сети и монтирования.
    crash::early_begin(&nvme_data, &nvme_mirror);
    if cfg!(feature = "early-panic-test") {
        panic!("early-panic-test: deliberate kernel panic before the data volume");
    }
    #[cfg(feature = "frag-test")]
    {
        let (held, freed) = memory::fragment_for_test(6 << 20);
        log!(
            "test",
            "frag-test: memory fragmented, {held} frames held, {freed} freed one by one, 6 MiB left contiguous"
        );
    }
    // Выпуск со своего диска (подписанный) вместо контейнера образа.
    release::set_image_site(ramdisk.site);
    let ramdisk = release::choose(
        ramdisk,
        nvme_releases,
        nvme_release_mirror,
        (&nvme_data, &nvme_mirror),
    );
    // Ядро выпуска без его программ: программы образа с ним не проверяли.
    if chain::chosen().is_some() && release::running_slot().is_none() {
        log!(
            "release",
            "ERROR: this kernel is from a release, but the release cannot be read again: rebooting in {} s",
            NET_RETRY_US / 1_000_000
        );
        serial::flush();
        time::spin_us(NET_RETRY_US);
        arch::reset();
    }
    // Ядро выпуска измерило ядро образа перед переходом.
    if chain::chosen().is_none() {
        tpm::measure_image();
    }
    // Её база в памяти: выпуск с той же базой может её не нести.
    release::set_running_base(ramdisk.base);
    release::set_running_parts(ramdisk.manifest, ramdisk.site);
    release::set_running_components(ramdisk.components);
    release::policy::set_running_gateway(ramdisk.gateway);
    apps::init(ramdisk.manifest);
    boot::set_image(ramdisk.id, ramdisk.manifest);
    // Адрес машины из секрета `net/ipv4` важнее ключей манифеста: секрет
    // свой у каждого сервера, образ и выпуски — общие.
    let (network, private_networks) = net::machine_networks(apps::get());
    if let Err(err) = net::init(network.as_ref(), private_networks) {
        // Не вечная остановка (FAILURES Я1): устройство могло не
        // ответить один раз. Пауза — чтобы постоянная причина не крутила
        // перезагрузки каждые несколько секунд.
        log!(
            "net",
            "ERROR: {err}: rebooting in {} s",
            NET_RETRY_US / 1_000_000
        );
        serial::flush();
        time::spin_us(NET_RETRY_US);
        arch::reset();
    }
    // Без архива дерево всё равно есть: корень и /tmp (tmpfs) для программ.
    fs::init(&ramdisk.layers());
    // Диск с ключами входа — до тома: тот забирает диски себе.
    firstboot::read_disk();
    // Том данных — до программ: они видят /data сразу (этап 10).
    if apps::get().is_some_and(|m| m.volume) {
        volume::init(nvme_data, nvme_mirror);
    }
    // Ключ хранилища — сразу после тома: им подписаны служебные файлы.
    vaultkey::init();
    // Шифрованный том открывается этим ключом.
    volume::unlock();
    // После тома: свой диск он берёт первым.
    if apps::get().is_some_and(|m| !m.files_areas().is_empty()) {
        filestore::init(nvme_files);
    }
    if apps::get().is_some_and(|m| !m.db_areas().is_empty()) {
        dbstore::init(nvme_db);
    }
    crash::early_done();
    let site = config::BUILTIN_HTTP.then(|| site::init(ramdisk.site, nvme_site));
    // Все окна устройств уже отображены: ни одной страницы W+X в ядре.
    memory::check_wx();
    let mut executor = executor::Executor::new();
    server::spawn(&mut executor, site);
    executor::spawn(fs::buried::collector());
    watchdog::spawn_test();
    tripwire::spawn_test();
    rng::spawn_reseed();
    vmgenid::spawn();
    acpi::spawn_power_button();
    #[cfg(feature = "vmbus")]
    hyperv_ic::spawn();
    #[cfg(feature = "vpci-test")]
    vpci::spawn_test();
    #[cfg(feature = "vmbus")]
    azure::spawn();
    smp::spawn_panic_test();
    itco::spawn_test();
    executor.run()
}

/// Проверки этапа 1: куча, выделение кадров через отображение физической памяти,
/// возврат из обработчика исключения.
fn self_test() {
    let mut v: Vec<u64> = Vec::with_capacity(1024);
    v.extend(0..1024);
    assert_eq!(v.iter().sum::<u64>(), 1023 * 1024 / 2);
    log!("test", "heap ok");

    let frame = memory::alloc_frames(1).expect("no free frames");
    let ptr = memory::phys_to_virt(frame) as *mut u64;
    // SAFETY: кадр только что выделен и доступен через отображение физической памяти.
    unsafe {
        ptr.write_volatile(0x5753_4f53);
        assert_eq!(ptr.read_volatile(), 0x5753_4f53);
    }
    log!("test", "frame {frame:#x} ok via physical mapping");

    x86_64::instructions::interrupts::int3();
    log!("test", "returned from breakpoint");
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    use core::sync::atomic::{AtomicU32, Ordering};
    // Паника внутри обработчика паники (например, при выводе): сразу сброс.
    // Метка — у каждого ядра своя: два ядра, взаимно ждавшие замков, паникуют
    // почти разом, и сброс вторым не дал бы первому записать отчёт.
    static PANICKING: AtomicU32 = AtomicU32::new(0);
    const _: () = assert!(smp::MAX_CPUS <= u32::BITS as usize);
    let me = 1 << smp::cpu_now();
    if PANICKING.fetch_or(me, Ordering::Relaxed) & me != 0 {
        serial::write_unlocked(b"\npanic while panicking, resetting\n");
        arch::reset()
    }
    log_raw!("panic", "{info}");
    log_raw!(
        "panic",
        "kernel heap: {} of {} KiB used, limit {} KiB",
        (metrics::HEAP_USED.get() + metrics::HEAP_CACHED.get()) >> 10,
        memory::heap_size() >> 10,
        memory::heap_limit() >> 10
    );
    die(qemu::ExitCode::Failure)
}

/// Остановка ядра после фатальной ошибки (паника, исключение в ядре):
/// пауза, чтобы сообщение успело на экран и в консоль, затем перезагрузка.
/// Сервер возвращается сам, а не ждёт, пока его перезапустят вручную. До
/// подключения тома пауза длиннее и растёт с каждым таким сбоем подряд
/// (`crash::reboot_delay_us`): детерминированный сбой образа не крутит
/// перезагрузки каждые несколько секунд.
pub fn reboot() -> ! {
    stop(None)
}

/// [`reboot`]; тестовая сборка (`qemu-exit`) вместо паузы завершает QEMU с
/// кодом `code`.
pub fn die(code: qemu::ExitCode) -> ! {
    stop(Some(code))
}

/// Отчёт о сбое — до вывода лога: вывод не должен ему помешать. Ни то, ни
/// другое не ждёт локов, которые мог держать прерванный код.
fn stop(code: Option<qemu::ExitCode>) -> ! {
    x86_64::instructions::interrupts::disable();
    let delay = crash::reboot_delay_us();
    wait_if_second(delay);
    // Программы на других ядрах не должны работать на состоянии, которое
    // сбой оставил на середине. Без списка ядер: он — в куче, а её замок мог
    // держать прерванный код. Сбой на другом ядре отчёт пишет через CPU 0,
    // поэтому там остальные останавливаются после отчёта.
    let first = smp::cpu_now() == 0;
    if first {
        // Ядро, остановленное посреди записи в лог, не отпустило бы его замок,
        // и отчёт вышел бы пустым.
        serial::between_records(smp::halt_others);
    }
    // Адреса сбоя без базы не разобрать (tools/kernel-trace.py).
    log_raw!("panic", "kernel base {:#x}", memory::kernel_base());
    if crash::early() {
        log_raw!(
            "panic",
            "kernel failure before the data volume was mounted ({} in a row before this one): rebooting in {} s",
            crash::early_failures(),
            delay / 1_000_000
        );
    } else {
        log_raw!("panic", "rebooting in {} s", delay / 1_000_000);
    }
    crash::save();
    if !first {
        smp::halt_others();
    }
    serial::flush_fatal();
    if let Some(code) = code {
        qemu::exit_now(code);
    }
    time::spin_us(delay);
    arch::reset()
}

/// Сбой уже разбирает другое ядро: отчёт и сброс — его, это только ждёт.
/// CPU 0 и отсюда пишет отчёт упавшего ядра: NMI доходит и при запрещённых
/// прерываниях. Если сброса нет дольше, чем нужно на отчёт и паузу `delay`,
/// машину сбрасывает это ядро.
fn wait_if_second(delay: u64) {
    use core::sync::atomic::{AtomicU32, Ordering};
    const REPORT_US: u64 = 30_000_000;
    /// Номер упавшего ядра + 1.
    static FAILED: AtomicU32 = AtomicU32::new(0);
    let me = u32::from(smp::cpu_now()) + 1;
    match FAILED.compare_exchange(0, me, Ordering::AcqRel, Ordering::Acquire) {
        Err(other) if other != me => {
            time::spin_us(REPORT_US + delay);
            arch::reset()
        }
        _ => {}
    }
}

/// Пауза перед перезагрузкой, если сеть не поднялась при загрузке.
const NET_RETRY_US: u64 = 30_000_000;
