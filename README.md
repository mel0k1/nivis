<div align="center">

<img src="assets/logo.jpg" alt="снежинка nivis" width="280"/>

# nivis

64-битное ядро на Rust, которое запускает Linux-программы без изменений.
Framekernel внутри, гибрид снаружи - смесь зовётся флейк-архитектурой.

[![CI](https://github.com/mel0k1/nivis/actions/workflows/ci.yml/badge.svg)](https://github.com/mel0k1/nivis/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-stable-orange.svg)](https://www.rust-lang.org)
[![ABI](https://img.shields.io/badge/ABI-linux--x86_64-blueviolet.svg)](ROADMAP.md)

🇷🇺 Русский | 🇬🇧 [English](README_EN.md)

</div>

## Что умеет

- boot через Limine 12 (long mode, higher half, framebuffer, memory map) на x86-64
- физическая память: bump → bitmap, свои страничные таблицы, куча ядра через `GlobalAlloc`
- потоки ядра и вытесняющий round-robin планировщик (тик 100 Гц от PIT)
- процессы в ring 3: GDT/TSS, SYSCALL, загрузчик ELF64, `fork` с копией адресного пространства
- ramfs в памяти ядра, файлы приезжают с загрузочного ISO через модули Limine; VFS-слой с таблицей монтирования: ramfs корень, ext2 read-only на диске (ATA PIO LBA48: суперблок, группы, иноды, каталоги, симлинки) - busybox читает и исполняется с ext2
- динамическая линковка: ET_DYN/PIE, загрузчик читает PT_INTERP, маппит ld.so через VFS рядом со стеком и отдаёт ему auxv (AT_BASE/AT_PHDR/AT_ENTRY/AT_EXECFN/AT_RANDOM); musl и динамический busybox (Alpine) работают с ext2-диска, libc за симлинком
- исполнение кривых файлов: `execve` пустого или битого файла отвечает ENOEXEC, а не паникой - загрузчик проверяет длину и таблицу program headers до первого чтения за границей
- Linux ABI: `read`/`write`/`writev`, `open`/`openat`/`close`, `lseek`, `getdents64`, `brk`/`mmap`/`mprotect`/`munmap` (mmap - и file-backed), `stat`/`lstat`/`fstat`, `dup2`, `fcntl`, `chdir`/`getcwd`, `uname`, `arch_prctl`, `fork`/`wait4`, `execve`, `kill`/`tgkill`/`rt_sigprocmask`
- virtio: virtio-blk (PCI legacy, DMA, bounce-буферы) как второй диск - ext2 монтируется и с него; virtio-net + свой стек TCP/IP (Ethernet/ARP/IPv4/ICMP/UDP/DHCP, TCP-клиент)
- хранилище реального железа: NVMe (админ+I/O-пары, PRP-чтения через HHDM) и AHCI (SATA через HBA: PRDT с 16-байтными элементами, PCI MMIO-окно мимо HHDM) - ext2 монтируется с каждого из четырёх дисков: ATA, virtio-blk, NVMe, AHCI; живые `storage:`-строки всех четырёх в fetch
- socket ABI: `socket`/`connect`/`bind`/`sendto`/`recvfrom`/`getsockopt`/`sendfile`/`poll`/`clock_gettime` для AF_INET; адрес по DHCP от slirp, busybox `wget` скачивает файл с HTTP-сервера хоста
- сеть вне кадра: сетевой стек собирается и как часть ядра, и как пользовательский процесс `netd` (флаг `NIVIS_NET=in|off`, по умолчанию off) - один и тот же код, два транспорта вызова (прямой и сообщения через IPC-каналы с правами); busybox `wget` работает в обеих позициях
- контейнеры: pid/uts/mount-namespace (clone с NEW*-флагами), chroot с симлинк-изоляцией, mount/umount2 tmpfs и procfs в namespace, RLIMIT_AS, убивающий нарушителя SIGKILL; busybox-контейнер в ktest изолирован по pid и по корню
- procfs: `/proc` смонтирован в VFS, `ls /proc` читается, `/proc/self/cmdline` и `/proc/self/status` (Name/State/Pid/PPid) генерируются из реестра процессов
- сигналы: доставка по default action - terminate-набор убивает процесс, `wait4` отдаёт номер сигнала; маска через `rt_sigprocmask` (SIGKILL/SIGSTOP неперехватываемы), SIGSEGV из page fault убивает процесс вместо паники ядра
- пайпы и сон (фаза 11): `pipe2`/`pipe`/`dup3` - настоящие пайпы шелла (`echo | cat`, `yes | head` с SIGPIPE по EPIPE), `nanosleep`/`clock_nanosleep` (включая TIMER_ABSTIME) по тик-часам, `readlink` по симлинку ext2; кольцо 64 КиБ, EOF по последнему писателю
- в QEMU работает статический busybox: `sh`, `echo`, `ls`, `cat`, `mkdir`, `rm`, `kill` и прочие applets через символьные ссылки; динамический busybox проходит musl-стартап целиком: ld.so поднимает libc, applet печатает приветствие, `kill` из shell завершает процесс (wait отдаёт 128+сигнал)
- ktest: 82 проверки в QEMU, CI гоняет fmt/clippy/тесты/загрузку - и ktest в обеих позициях сетевого луча
- UEFI и реальное железо: гибридный ISO грузится и через BIOS, и через UEFI (CI гоняет ktest через OVMF); `mkusb.sh` строит dd-able USB-образ для реальных машин - BIOS и UEFI, шелл по умолчанию, ktest в меню
- Лицо системы: команда `fetch` (fastfetch-панель с пчелой-маскотом, uptime, памятью и живыми `storage:`-строками драйверов); баннера при загрузке нет

```bash
git clone https://github.com/mel0k1/nivis.git
cd nivis
cargo build && cargo test
make run           # shell busybox в QEMU, выход: Ctrl-A, X
make ktest         # 82 проверки, код выхода 33 или 35
make ktest NET=in  # то же со стеком сети в кадре
make usb           # dd-able USB-образ: BIOS и UEFI, шелл по умолчанию
```

Реальная машина (x86_64): `dd if=build/nivis-usb.img of=/dev/sdX bs=4M conv=fsync` - один стик грузится и через BIOS, и через UEFI; в меню - шелл по умолчанию и ktest. UEFI-прогон в QEMU: `FIRMWARE=ovmf ./scripts/run-ktest.sh`.

Нужен Rust (версия пинется в rust-toolchain.toml), для запуска - qemu-system-x86, xorriso и e2fsprogs.

## Флейк-архитектура

Маленький кадр (frame) на unsafe Rust прячет железо: serial, framebuffer, IDT, GDT, PIC/PIT,
страничные таблицы. Всё остальное - память, процессы, VFS, слой ABI - safe Rust. Каждый луч
может жить в кадре (прямой вызов) или вне его как процесс (IPC) - позиция задаётся сборкой,
интерфейс один и тот же. Сетевой стек по умолчанию вне кадра, остальное внутри.

```
     ┌──────┐            ┌─────┬──────┐            ┌──────────┐
     │ сеть │────────────│ КАДР│unsafe│────────────│ процессы │
     └──────┘            └─────┴──────┘            └──────────┘
     ┌──────┐            │  VFS  Linux ABI  │          ┌──────────┐
     │драйверы│───────────│   memory  sched  │──────────│ Linux ABI│
     └──────┘            └──────────────────┘          └──────────┘
```

Подробнее: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), покрытие ABI - [docs/abi.md](docs/abi.md). Терминология framekernel -
заслуга проекта [Asterinas](https://github.com/asterinas/asterinas); код не пересекается,
лицензия у них MPL-2.0, у нас MIT.

## Структура

```
crates/
├── nivis-core/    # кадр + mm-луч: serial, framebuffer, IDT/GDT, PIC/PIT, аллокаторы, пейджинг
├── nivis-abi/     # номера syscall, errno и флаги из Linux ABI
├── nivis-user/    # ring-3 фиксатор ktest: hello/segv через syscall
├── nivis-netd/    # сетевой луч вне кадра: тот же стек как ring-3 процесс (NIVIS_NET=off)
└── nivis-kernel/  # бинарник ядра: boot, vfs, ramfs, процессы, планировщик, syscalls, ktest
boot/              # конфиги меню Limine
scripts/           # get-limine.sh, get-busybox.sh, mkiso.sh, mkext2.sh
docs/ARCHITECTURE.md
ROADMAP.md         # фазы и критерии готовности
```

## Участвовать

Читай [CONTRIBUTING.md](CONTRIBUTING.md). Входные точки - задачи фаз 5-6 роадмапа: ext2,
динамический линкер, virtio. Идеи по архитектуре - в discussions.

## Лицензия

[MIT](LICENSE).
