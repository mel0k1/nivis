# Покрытие Linux ABI (x86-64)

Номера системных вызовов, которые понимает ядро на момент фазы 6,
и что каждый из них делает. Источник истины - `crates/nivis-abi/src/syscall.rs`
(константы) и `syscalls.rs` ядра (диспетчер). Неизвестные номера отвечают
`ENOSYS`, как Linux без установленной фичи.

| № | Вызов | Примечание |
|---|-------|------------|
| 0 | `read` | файлы и консоль; сокеты читают TCP/UDP |
| 1 | `write` | файлы, консоль, сокеты |
| 2 | `open` | через openat-путь |
| 3 | `close` | файлы; сокеты закрывают соединение |
| 4 | `stat` | ramfs, ext2, procfs |
| 5 | `fstat` | тот же отчёт по дескриптору |
| 6 | `lstat` | симлинк-семантика resolve_follow |
| 7 | `poll` | ответ «готов» для известных fd |
| 8 | `lseek` | файлы; курсор fd |
| 9 | `mmap` | anon + file-backed, MAP_FIXED |
| 10 | `mprotect` | права на тех же кадрах (RELRO) |
| 11 | `munmap` | анонимные и file-backed |
| 12 | `brk` | рост из конца образа |
| 13 | `rt_sigaction` | принят, действия - по умолчанию |
| 14 | `rt_sigprocmask` | маска, pending-доставка |
| 16 | `ioctl` | ENOTTY (не терминал) |
| 17 | `pread64` | ld.so читает заголовки библиотек |
| 19 | `readv` | stdio ld.so и musl |
| 20 | `writev` | stdio busybox |
| 27 | `-` | не реализован (musl poll ходит на 7) |
| 33 | `dup2` | редиректы shell |
| 38 | `setitimer` | принят, таймер не тикает |
| 39 | `getpid` | |
| 40 | `sendfile` | socket→file и file→file |
| 41 | `socket` | AF_INET, SOCK_STREAM/SOCK_DGRAM |
| 42 | `connect` | TCP-хендшейк внутри вызова |
| 44 | `sendto` | musl send; dest перекрывает remote |
| 45 | `recvfrom` | musl recv; source заполняется |
| 49 | `bind` | UDP-порт; TCP - pass |
| 54 | `setsockopt` | принят, таймауты игнорируются |
| 55 | `getsockopt` | SO_ERROR=0, SO_*TIMEO=0 |
| 57 | `fork` | копия адресного пространства |
| 59 | `execve` | ELF64 + PT_INTERP через VFS |
| 60 | `exit` | |
| 61 | `wait4` | код выхода и 128+N от сигналов |
| 62 | `kill` | positive pid, default actions |
| 63 | `uname` | |
| 72 | `fcntl` | F_DUPFD/F_GETFL/... |
| 79 | `getcwd` | |
| 80 | `chdir` | |
| 96 | `gettimeofday` | тик-часы |
| 102 | `getuid` | 0 (single-user) |
| 104 | `getgid` | 0 |
| 105 | `setuid` | 0, no-op |
| 106 | `setgid` | 0, no-op |
| 107 | `geteuid` | 0 |
| 108 | `getegid` | 0 |
| 110 | `getppid` | |
| 158 | `arch_prctl` | ARCH_SET_FS (TLS) |
| 186 | `gettid` | как getpid |
| 217 | `getdents64` | ramfs, ext2, procfs |
| 218 | `set_tid_address` | |
| 228 | `clock_gettime` | тик-часы |
| 231 | `exit_group` | закрывает и сокеты |
| 234 | `tgkill` | musl raise |
| 257 | `openat` | основной путь открытия |

## Форматы и конвенции

- `sockaddr_in` (16 байт) парсится для AF_INET: family, порт в wire order, адрес.
- Времена - по тикам PIT (100 Гц); реального RTC нет, epoch-время отсутствует.
- Сигналы доставляются по default actions; перехват через `rt_sigaction`
  пока не хранит обработчики - musl стартап это терпит.
- Идентификаторы возвращают 0: система single-user.
См. также [ROADMAP.md](../blob/main/ROADMAP.md) - фазы 4-5, где ABI рос.
