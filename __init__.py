# ruff: noqa: F401, F403, F405, E702
from Mypwn.main_func import * 
from Mypwn.uploader import *
from pwn import shellcraft as _shellcraft
from typing import Callable, Any, cast

# === === === === SYSCALL === === === ===
SYS_restart_syscall: int; SYS_exit: int; SYS_fork: int; SYS_read: int; SYS_write: int
SYS_open: int; SYS_close: int; SYS_waitpid: int; SYS_creat: int; SYS_link: int
SYS_unlink: int; SYS_execve: int; SYS_chdir: int; SYS_time: int; SYS_mknod: int
SYS_chmod: int; SYS_lchown: int; SYS_break: int; SYS_oldstat: int; SYS_lseek: int
SYS_getpid: int; SYS_mount: int; SYS_umount: int; SYS_setuid: int; SYS_getuid: int
SYS_stime: int; SYS_ptrace: int; SYS_alarm: int; SYS_oldfstat: int; SYS_pause: int
SYS_utime: int; SYS_stty: int; SYS_gtty: int; SYS_access: int; SYS_nice: int
SYS_ftime: int; SYS_sync: int; SYS_kill: int; SYS_rename: int; SYS_mkdir: int
SYS_rmdir: int; SYS_dup: int; SYS_pipe: int; SYS_times: int; SYS_prof: int
SYS_brk: int; SYS_setgid: int; SYS_getgid: int; SYS_signal: int; SYS_geteuid: int
SYS_getegid: int; SYS_acct: int; SYS_umount2: int; SYS_lock: int; SYS_ioctl: int
SYS_fcntl: int; SYS_mpx: int; SYS_setpgid: int; SYS_ulimit: int; SYS_oldolduname: int
SYS_umask: int; SYS_chroot: int; SYS_ustat: int; SYS_dup2: int; SYS_getppid: int
SYS_getpgrp: int; SYS_setsid: int; SYS_sigaction: int; SYS_sgetmask: int; SYS_ssetmask: int
SYS_setreuid: int; SYS_setregid: int; SYS_sigsuspend: int; SYS_sigpending: int; SYS_sethostname: int
SYS_setrlimit: int; SYS_getrlimit: int; SYS_getrusage: int; SYS_gettimeofday: int; SYS_settimeofday: int
SYS_getgroups: int; SYS_setgroups: int; SYS_select: int; SYS_symlink: int; SYS_oldlstat: int
SYS_readlink: int; SYS_uselib: int; SYS_swapon: int; SYS_reboot: int; SYS_readdir: int
SYS_mmap: int; SYS_munmap: int; SYS_truncate: int; SYS_ftruncate: int; SYS_fchmod: int
SYS_fchown: int; SYS_getpriority: int; SYS_setpriority: int; SYS_profil: int; SYS_statfs: int
SYS_fstatfs: int; SYS_ioperm: int; SYS_socketcall: int; SYS_syslog: int; SYS_setitimer: int
SYS_getitimer: int; SYS_stat: int; SYS_lstat: int; SYS_fstat: int; SYS_olduname: int
SYS_iopl: int; SYS_vhangup: int; SYS_idle: int; SYS_vm86old: int; SYS_wait4: int
SYS_swapoff: int; SYS_sysinfo: int; SYS_ipc: int; SYS_fsync: int; SYS_sigreturn: int
SYS_clone: int; SYS_setdomainname: int; SYS_uname: int; SYS_modify_ldt: int; SYS_adjtimex: int
SYS_mprotect: int; SYS_sigprocmask: int; SYS_create_module: int; SYS_init_module: int; SYS_delete_module: int
SYS_get_kernel_syms: int; SYS_quotactl: int; SYS_getpgid: int; SYS_fchdir: int; SYS_bdflush: int
SYS_sysfs: int; SYS_personality: int; SYS_afs_syscall: int; SYS_setfsuid: int; SYS_setfsgid: int
SYS__llseek: int; SYS_getdents: int; SYS__newselect: int; SYS_flock: int; SYS_msync: int
SYS_readv: int; SYS_writev: int; SYS_getsid: int; SYS_fdatasync: int; SYS__sysctl: int
SYS_mlock: int; SYS_munlock: int; SYS_mlockall: int; SYS_munlockall: int; SYS_sched_setparam: int
SYS_sched_getparam: int; SYS_sched_setscheduler: int; SYS_sched_getscheduler: int; SYS_sched_yield: int; SYS_sched_get_priority_max: int
SYS_sched_get_priority_min: int; SYS_sched_rr_get_interval: int; SYS_nanosleep: int; SYS_mremap: int; SYS_setresuid: int
SYS_getresuid: int; SYS_vm86: int; SYS_query_module: int; SYS_poll: int; SYS_nfsservctl: int
SYS_setresgid: int; SYS_getresgid: int; SYS_prctl: int; SYS_rt_sigreturn: int; SYS_rt_sigaction: int
SYS_rt_sigprocmask: int; SYS_rt_sigpending: int; SYS_rt_sigtimedwait: int; SYS_rt_sigqueueinfo: int; SYS_rt_sigsuspend: int
SYS_pread64: int; SYS_pwrite64: int; SYS_chown: int; SYS_getcwd: int; SYS_capget: int
SYS_capset: int; SYS_sigaltstack: int; SYS_sendfile: int; SYS_getpmsg: int; SYS_putpmsg: int
SYS_vfork: int; SYS_ugetrlimit: int; SYS_mmap2: int; SYS_truncate64: int; SYS_ftruncate64: int
SYS_stat64: int; SYS_lstat64: int; SYS_fstat64: int; SYS_lchown32: int; SYS_getuid32: int
SYS_getgid32: int; SYS_geteuid32: int; SYS_getegid32: int; SYS_setreuid32: int; SYS_setregid32: int
SYS_getgroups32: int; SYS_setgroups32: int; SYS_fchown32: int; SYS_setresuid32: int; SYS_getresuid32: int
SYS_setresgid32: int; SYS_getresgid32: int; SYS_chown32: int; SYS_setuid32: int; SYS_setgid32: int
SYS_setfsuid32: int; SYS_setfsgid32: int; SYS_pivot_root: int; SYS_mincore: int; SYS_madvise: int
SYS_getdents64: int; SYS_fcntl64: int; SYS_not_implemented_222: int; SYS_not_implemented_223: int; SYS_gettid: int
SYS_readahead: int; SYS_setxattr: int; SYS_lsetxattr: int; SYS_fsetxattr: int; SYS_getxattr: int
SYS_lgetxattr: int; SYS_fgetxattr: int; SYS_listxattr: int; SYS_llistxattr: int; SYS_flistxattr: int
SYS_removexattr: int; SYS_lremovexattr: int; SYS_fremovexattr: int; SYS_tkill: int; SYS_sendfile64: int
SYS_futex: int; SYS_sched_setaffinity: int; SYS_sched_getaffinity: int; SYS_set_thread_area: int; SYS_get_thread_area: int
SYS_io_setup: int; SYS_io_destroy: int; SYS_io_getevents: int; SYS_io_submit: int; SYS_io_cancel: int
SYS_fadvise64: int; SYS_not_implemented_251: int; SYS_exit_group: int; SYS_lookup_dcookie: int; SYS_epoll_create: int
SYS_epoll_ctl: int; SYS_epoll_wait: int; SYS_remap_file_pages: int; SYS_set_tid_address: int; SYS_timer_create: int
SYS_timer_settime: int; SYS_timer_gettime: int; SYS_timer_getoverrun: int; SYS_timer_delete: int; SYS_clock_settime: int
SYS_clock_gettime: int; SYS_clock_getres: int; SYS_clock_nanosleep: int; SYS_statfs64: int; SYS_fstatfs64: int
SYS_tgkill: int; SYS_utimes: int; SYS_fadvise64_64: int; SYS_vserver: int; SYS_mbind: int
SYS_get_mempolicy: int; SYS_set_mempolicy: int; SYS_mq_open: int; SYS_mq_unlink: int; SYS_mq_timedsend: int
SYS_mq_timedreceive: int; SYS_mq_notify: int; SYS_mq_getsetattr: int; SYS_kexec_load: int; SYS_waitid: int
SYS_not_implemented_285: int; SYS_add_key: int; SYS_request_key: int; SYS_keyctl: int; SYS_ioprio_set: int
SYS_ioprio_get: int; SYS_inotify_init: int; SYS_inotify_add_watch: int; SYS_inotify_rm_watch: int; SYS_migrate_pages: int
SYS_openat: int; SYS_mkdirat: int; SYS_mknodat: int; SYS_fchownat: int; SYS_futimesat: int
SYS_fstatat64: int; SYS_unlinkat: int; SYS_renameat: int; SYS_linkat: int; SYS_symlinkat: int
SYS_readlinkat: int; SYS_fchmodat: int; SYS_faccessat: int; SYS_pselect6: int; SYS_ppoll: int
SYS_unshare: int; SYS_set_robust_list: int; SYS_get_robust_list: int; SYS_splice: int; SYS_sync_file_range: int
SYS_tee: int; SYS_vmsplice: int; SYS_move_pages: int; SYS_getcpu: int; SYS_epoll_pwait: int
SYS_utimensat: int; SYS_signalfd: int; SYS_timerfd_create: int; SYS_eventfd: int; SYS_fallocate: int
SYS_timerfd_settime: int; SYS_timerfd_gettime: int; SYS_signalfd4: int; SYS_eventfd2: int; SYS_epoll_create1: int
SYS_dup3: int; SYS_pipe2: int; SYS_inotify_init1: int; SYS_preadv: int; SYS_pwritev: int
SYS_rt_tgsigqueueinfo: int; SYS_perf_event_open: int; SYS_recvmmsg: int; SYS_fanotify_init: int; SYS_fanotify_mark: int
SYS_prlimit64: int; SYS_name_to_handle_at: int; SYS_open_by_handle_at: int; SYS_clock_adjtime: int; SYS_syncfs: int
SYS_sendmmsg: int; SYS_setns: int; SYS_process_vm_readv: int; SYS_process_vm_writev: int; SYS_kcmp: int
SYS_finit_module: int; SYS_sched_setattr: int; SYS_sched_getattr: int; SYS_renameat2: int; SYS_seccomp: int
SYS_getrandom: int; SYS_memfd_create: int; SYS_bpf: int; SYS_execveat: int; SYS_socket: int
SYS_socketpair: int; SYS_bind: int; SYS_connect: int; SYS_listen: int; SYS_accept4: int
SYS_getsockopt: int; SYS_setsockopt: int; SYS_getsockname: int; SYS_getpeername: int; SYS_sendto: int
SYS_sendmsg: int; SYS_recvfrom: int; SYS_recvmsg: int; SYS_shutdown: int; SYS_userfaultfd: int
SYS_membarrier: int; SYS_mlock2: int; SYS_copy_file_range: int; SYS_preadv2: int; SYS_pwritev2: int
SYS_pkey_mprotect: int; SYS_pkey_alloc: int; SYS_pkey_free: int; SYS_statx: int; SYS_arch_prctl: int
SYS_accept: int; SYS_epoll_ctl_old: int; SYS_msgrcv: int; SYS_msgsnd: int; SYS_newfstatat: int
SYS_security: int; SYS_semctl: int; SYS_semget: int; SYS_semop: int; SYS_semtimedop: int
SYS_epoll_wait_old: int; SYS_tuxcall: int; SYS_msgctl: int; SYS_msgget: int
SYS_shmat: int; SYS_shmctl: int; SYS_shmdt: int; SYS_shmget: int
SYS_sysctl: int
SYS_cachestat: int; SYS_clone3: int; SYS_close_range: int; SYS_epoll_pwait2: int
SYS_faccessat2: int; SYS_fchmodat2: int; SYS_fsconfig: int; SYS_fsmount: int
SYS_fsopen: int; SYS_fspick: int; SYS_futex_requeue: int; SYS_futex_wait: int
SYS_futex_waitv: int; SYS_futex_wake: int; SYS_io_pgetevents: int
SYS_io_uring_enter: int; SYS_io_uring_register: int; SYS_io_uring_setup: int
SYS_kexec_file_load: int; SYS_landlock_add_rule: int
SYS_landlock_create_ruleset: int; SYS_landlock_restrict_self: int
SYS_listmount: int; SYS_lsm_get_self_attr: int; SYS_lsm_list_modules: int
SYS_lsm_set_self_attr: int; SYS_map_shadow_stack: int; SYS_memfd_secret: int
SYS_mount_setattr: int; SYS_move_mount: int; SYS_mseal: int; SYS_open_tree: int
SYS_openat2: int; SYS_pidfd_getfd: int; SYS_pidfd_open: int
SYS_pidfd_send_signal: int; SYS_process_madvise: int; SYS_process_mrelease: int
SYS_quotactl_fd: int; SYS_rseq: int; SYS_set_mempolicy_home_node: int
SYS_statmount: int
# === === === ===  E N D  === === === ===

_base_all = [
    'io', 'elf', 'libc', 'init', 'iopen', 'GDB', 'shell',
    's', 'sl', 'sa', 'sla', 'rcv', 'rcu',
    'get_log_function', 'get_loglevel_function',
    'Tool', 'Template', 'FmtStrHelper',
    'safe_linking_enabled', 'protect_ptr', 'reveal_ptr',
    'safe_linking_encrypt', 'safe_linking_decrypt',
    'safe_linking_demangle', 'safe_linking_decrypt_guess',
    'malloc_alignment', 'malloc_minsize', 'malloc_request2size',
    'tcache_tidx2csize', 'tcache_tidx2usize',
    'tcache_csize2tidx', 'tcache_usize2tidx', 'tcache_idx',
    'TcacheLayout', 'tcache_layout', 'TcachePerThreadStruct', 'edit_tcache_perthread', 'write_tcache',
    'ShellCommandError', 'make_terminal_reply', 'run_cmd', 'wait_for', 'wait_for_shell', 'prepare_shell',
    'upload_data', 'upload', 'execute', 'execute_and_wait', 'upload_and_run',
    'sc',
]
_syscall_names = [
    "SYS_accept", "SYS_accept4", "SYS_access", "SYS_acct", "SYS_add_key", "SYS_adjtimex", "SYS_afs_syscall", "SYS_alarm", "SYS_arch_prctl", "SYS_bdflush", "SYS_bind", "SYS_bpf", "SYS_break", "SYS_brk", "SYS_capget", "SYS_capset", "SYS_chdir", "SYS_chmod", "SYS_chown", "SYS_chown32", "SYS_chroot", "SYS_clock_adjtime", "SYS_clock_getres", "SYS_clock_gettime", "SYS_clock_nanosleep", "SYS_clock_settime", "SYS_clone", "SYS_close", "SYS_connect", "SYS_copy_file_range", "SYS_creat", "SYS_create_module", "SYS_delete_module", "SYS_dup", "SYS_dup2", "SYS_dup3", "SYS_epoll_create", "SYS_epoll_create1", "SYS_epoll_ctl", "SYS_epoll_ctl_old", "SYS_epoll_pwait", "SYS_epoll_wait", "SYS_epoll_wait_old", "SYS_eventfd", "SYS_eventfd2", "SYS_execve", "SYS_execveat", "SYS_exit", "SYS_exit_group", "SYS_faccessat", "SYS_fadvise64", "SYS_fadvise64_64", "SYS_fallocate", "SYS_fanotify_init", "SYS_fanotify_mark", "SYS_fchdir", "SYS_fchmod", "SYS_fchmodat", "SYS_fchown", "SYS_fchown32", "SYS_fchownat", "SYS_fcntl", "SYS_fcntl64", "SYS_fdatasync", "SYS_fgetxattr", "SYS_finit_module", "SYS_flistxattr", "SYS_flock", "SYS_fork", "SYS_fremovexattr", "SYS_fsetxattr", "SYS_fstat", "SYS_fstat64", "SYS_fstatfs", "SYS_fstatfs64", "SYS_fsync", "SYS_ftime", "SYS_ftruncate", "SYS_ftruncate64", "SYS_futex", "SYS_futimesat", "SYS_get_kernel_syms", "SYS_get_mempolicy", "SYS_get_robust_list", "SYS_get_thread_area", "SYS_getcpu", "SYS_getcwd", "SYS_getdents", "SYS_getdents64", "SYS_getegid", "SYS_getegid32", "SYS_geteuid", "SYS_geteuid32", "SYS_getgid", "SYS_getgid32", "SYS_getgroups", "SYS_getgroups32", "SYS_getitimer", "SYS_getpeername", "SYS_getpgid", "SYS_getpgrp", "SYS_getpid", "SYS_getpmsg", "SYS_getppid", "SYS_getpriority", "SYS_getrandom", "SYS_getresgid", "SYS_getresgid32", "SYS_getresuid", "SYS_getresuid32", "SYS_getrlimit", "SYS_getrusage", "SYS_getsid", "SYS_getsockname", "SYS_getsockopt", "SYS_gettid", "SYS_gettimeofday", "SYS_getuid", "SYS_getuid32", "SYS_getxattr", "SYS_gtty", "SYS_idle", "SYS_init_module", "SYS_inotify_add_watch", "SYS_inotify_init", "SYS_inotify_init1", "SYS_inotify_rm_watch", "SYS_io_cancel", "SYS_io_destroy", "SYS_io_getevents", "SYS_io_setup", "SYS_io_submit", "SYS_ioperm", "SYS_iopl", "SYS_ioprio_get", "SYS_ioprio_set", "SYS_ipc", "SYS_kcmp", "SYS_kexec_load", "SYS_keyctl", "SYS_kill", "SYS_lchown", "SYS_lchown32", "SYS_lgetxattr", "SYS_link", "SYS_linkat", "SYS_listen", "SYS_listxattr", "SYS_llistxattr", "SYS_lock", "SYS_lookup_dcookie", "SYS_lremovexattr", "SYS_lseek", "SYS_lsetxattr", "SYS_lstat", "SYS_lstat64", "SYS_madvise", "SYS_mbind", "SYS_membarrier", "SYS_memfd_create", "SYS_migrate_pages", "SYS_mincore", "SYS_mkdir", "SYS_mkdirat", "SYS_mknod", "SYS_mknodat", "SYS_mlock", "SYS_mlock2", "SYS_mlockall", "SYS_mmap", "SYS_mmap2", "SYS_modify_ldt", "SYS_mount", "SYS_move_pages", "SYS_mprotect", "SYS_mpx", "SYS_mq_getsetattr", "SYS_mq_notify", "SYS_mq_open", "SYS_mq_timedreceive", "SYS_mq_timedsend", "SYS_mq_unlink", "SYS_mremap", "SYS_msgctl", "SYS_msgget", "SYS_msgrcv", "SYS_msgsnd", "SYS_msync", "SYS_munlock", "SYS_munlockall", "SYS_munmap", "SYS_name_to_handle_at", "SYS_nanosleep", "SYS_newfstatat", "SYS_nfsservctl", "SYS_nice", "SYS_not_implemented_222", "SYS_not_implemented_223", "SYS_not_implemented_251", "SYS_not_implemented_285", "SYS_oldfstat", "SYS_oldlstat", "SYS_oldolduname", "SYS_oldstat", "SYS_olduname", "SYS_open", "SYS_open_by_handle_at", "SYS_openat", "SYS_pause", "SYS_perf_event_open", "SYS_personality", "SYS_pipe", "SYS_pipe2", "SYS_pivot_root", "SYS_pkey_alloc", "SYS_pkey_free", "SYS_pkey_mprotect", "SYS_poll", "SYS_ppoll", "SYS_prctl", "SYS_pread64", "SYS_preadv", "SYS_preadv2", "SYS_prlimit64", "SYS_process_vm_readv", "SYS_process_vm_writev", "SYS_prof", "SYS_profil", "SYS_pselect6", "SYS_ptrace", "SYS_putpmsg", "SYS_pwrite64", "SYS_pwritev", "SYS_pwritev2", "SYS_query_module", "SYS_quotactl", "SYS_read", "SYS_readahead", "SYS_readdir", "SYS_readlink", "SYS_readlinkat", "SYS_readv", "SYS_reboot", "SYS_recvmmsg", "SYS_recvfrom", "SYS_recvmsg", "SYS_remap_file_pages", "SYS_removexattr", "SYS_rename", "SYS_renameat", "SYS_renameat2", "SYS_request_key", "SYS_restart_syscall", "SYS_rmdir", "SYS_rt_sigaction", "SYS_rt_sigpending", "SYS_rt_sigprocmask", "SYS_rt_sigqueueinfo", "SYS_rt_sigreturn", "SYS_rt_sigsuspend", "SYS_rt_sigtimedwait", "SYS_rt_tgsigqueueinfo", "SYS_sched_get_priority_max", "SYS_sched_get_priority_min", "SYS_sched_getaffinity", "SYS_sched_getattr", "SYS_sched_getparam", "SYS_sched_getscheduler", "SYS_sched_rr_get_interval", "SYS_sched_setaffinity", "SYS_sched_setattr", "SYS_sched_setparam", "SYS_sched_setscheduler", "SYS_sched_yield", "SYS_seccomp", "SYS_security", "SYS_select", "SYS_semctl", "SYS_semget", "SYS_semop", "SYS_semtimedop", "SYS_sendfile", "SYS_sendfile64", "SYS_sendmmsg", "SYS_sendmsg", "SYS_sendto", "SYS_set_mempolicy", "SYS_set_robust_list", "SYS_set_thread_area", "SYS_set_tid_address", "SYS_setdomainname", "SYS_setfsgid", "SYS_setfsgid32", "SYS_setfsuid", "SYS_setfsuid32", "SYS_setgid", "SYS_setgid32", "SYS_setgroups", "SYS_setgroups32", "SYS_sethostname", "SYS_setitimer", "SYS_setns", "SYS_setpgid", "SYS_setpriority", "SYS_setregid", "SYS_setregid32", "SYS_setresgid", "SYS_setresgid32", "SYS_setresuid", "SYS_setresuid32", "SYS_setreuid", "SYS_setreuid32", "SYS_setrlimit", "SYS_setsid", "SYS_setsockopt", "SYS_settimeofday", "SYS_setuid", "SYS_setuid32", "SYS_setxattr", "SYS_sgetmask", "SYS_shmat", "SYS_shmctl", "SYS_shmdt", "SYS_shmget", "SYS_shutdown", "SYS_sigaction", "SYS_sigaltstack", "SYS_signal", "SYS_signalfd", "SYS_signalfd4", "SYS_sigpending", "SYS_sigprocmask", "SYS_sigreturn", "SYS_sigsuspend", "SYS_socket", "SYS_socketcall", "SYS_socketpair", "SYS_splice", "SYS_ssetmask", "SYS_stat", "SYS_stat64", "SYS_statfs", "SYS_statfs64", "SYS_statx", "SYS_stime", "SYS_stty", "SYS_swapoff", "SYS_swapon", "SYS_symlink", "SYS_symlinkat", "SYS_sync", "SYS_sync_file_range", "SYS_syncfs", "SYS_sysctl", "SYS_sysfs", "SYS_sysinfo", "SYS_syslog", "SYS_tee", "SYS_tgkill", "SYS_time", "SYS_timer_create", "SYS_timer_delete", "SYS_timer_getoverrun", "SYS_timer_gettime", "SYS_timer_settime", "SYS_timerfd_create", "SYS_timerfd_gettime", "SYS_timerfd_settime", "SYS_times", "SYS_tkill", "SYS_truncate", "SYS_truncate64", "SYS_tuxcall", "SYS_ugetrlimit", "SYS_ulimit", "SYS_umask", "SYS_umount", "SYS_umount2", "SYS_uname", "SYS_unlink", "SYS_unlinkat", "SYS_unshare", "SYS_uselib", "SYS_userfaultfd", "SYS_ustat", "SYS_utime", "SYS_utimensat", "SYS_utimes", "SYS_vfork", "SYS_vhangup", "SYS_vm86", "SYS_vm86old", "SYS_vmsplice", "SYS_vserver", "SYS_wait4", "SYS_waitid", "SYS_waitpid", "SYS_write", "SYS_writev"
]
_syscall_names += [
    "SYS__llseek", "SYS__newselect", "SYS__sysctl", "SYS_cachestat",
    "SYS_clone3", "SYS_close_range", "SYS_epoll_pwait2", "SYS_faccessat2",
    "SYS_fchmodat2", "SYS_fsconfig", "SYS_fsmount", "SYS_fsopen",
    "SYS_fspick", "SYS_fstatat64", "SYS_futex_requeue", "SYS_futex_wait",
    "SYS_futex_waitv", "SYS_futex_wake", "SYS_io_pgetevents",
    "SYS_io_uring_enter", "SYS_io_uring_register", "SYS_io_uring_setup",
    "SYS_ioctl", "SYS_kexec_file_load", "SYS_landlock_add_rule",
    "SYS_landlock_create_ruleset", "SYS_landlock_restrict_self",
    "SYS_listmount", "SYS_lsm_get_self_attr", "SYS_lsm_list_modules",
    "SYS_lsm_set_self_attr", "SYS_map_shadow_stack", "SYS_memfd_secret",
    "SYS_mount_setattr", "SYS_move_mount", "SYS_mseal", "SYS_open_tree",
    "SYS_openat2", "SYS_pidfd_getfd", "SYS_pidfd_open",
    "SYS_pidfd_send_signal", "SYS_process_madvise", "SYS_process_mrelease",
    "SYS_quotactl_fd", "SYS_rseq", "SYS_set_mempolicy_home_node",
    "SYS_statmount",
]

__all__ = _base_all
__all__ += _syscall_names

for _n in _syscall_names:
    globals()[_n] = 0

# --- 静态类型声明 (给 IDE 看的) ---
elf: ELF = cast(ELF, None)
libc: ELF = cast(ELF, None)
io: process | remote = cast(process, None)

sc: Any = _shellcraft

# 预定义 GDB 函数原型
def GDB(target_obj: Any = None, scripts: str = ""): ...
def shell(): ...

# 预定义快捷交互函数原型
def s(data: bytes): ...
def sl(data: bytes): ...
def sa(delim: bytes, data: bytes): ...
def sla(delim: bytes, data: bytes): ...
def rcv(num: int = 4096) -> bytes: ...
def rcu(delim: bytes, drop: bool = False) -> bytes: ...
# ------------------------------
