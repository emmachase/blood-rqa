// The crash log, the one part that isn't Blood.
//
// A program that breaks one of Blood's checks says why on stderr and ends right there, so nothing in Blood
// can write the log then. Windows still tells the program it's ending, which is where this writes it: the
// latest log lines, kept here as they're logged, and what was said on stderr, which goes to a pipe of ours
// while the log is armed.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>

#define KEPT (8u << 20)
static char *kept;
static uint64_t kept_total;
static SRWLOCK kept_lock = SRWLOCK_INIT;
static volatile LONG armed;
static HANDLE stderr_was, stderr_read;

void rqa_crash_note(const uint8_t *line, size_t size) {
    if (!armed || size >= KEPT) return;
    AcquireSRWLockExclusive(&kept_lock);
    size_t at = (size_t)(kept_total % KEPT), first = size < KEPT - at ? size : KEPT - at;
    memcpy(kept + at, line, first);
    memcpy(kept, line + first, size - first);
    kept_total += size;
    ReleaseSRWLockExclusive(&kept_lock);
}

static void put(HANDLE file, const void *data, size_t size) {
    DWORD wrote;
    if (file && file != INVALID_HANDLE_VALUE && size > 0) WriteFile(file, data, (DWORD)size, &wrote, NULL);
}

static void put_text(HANDLE file, const char *text) { put(file, text, strlen(text)); }

static void write_crash_log(const char *why) {
    if (InterlockedExchange(&armed, 0) == 0) return;
    // Every other thread is gone or stuck by now, whatever they held stays held
    static char said[65536];
    DWORD got = 0, waiting = 0;
    if (stderr_read && PeekNamedPipe(stderr_read, NULL, 0, NULL, &waiting, NULL) && waiting > 0)
        ReadFile(stderr_read, said, waiting < sizeof said ? waiting : sizeof said, &got, NULL);
    HANDLE out = stderr_was;
    put(out, said, got);
    put_text(out, "the application panicked, this is a bug, please report it on GitHub or Discord\r\n");
    HANDLE file = CreateFileW(L"crashlog.txt", GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file != INVALID_HANDLE_VALUE) {
        size_t at = (size_t)(kept_total % KEPT);
        if (kept_total > KEPT) put(file, kept + at, KEPT - at);
        put(file, kept, at);
        put_text(file, "\n\n");
        put(file, said, got);
        put_text(file, why);
        CloseHandle(file);
        put_text(out, "wrote crashlog to crashlog.txt\r\n");
    }
    DWORD mode;
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    if (GetConsoleMode(in, &mode)) {
        put_text(out, "press enter to close\r\n");
        wchar_t line[256];
        DWORD n;
        ReadConsoleW(in, line, 256, &n, NULL);
    }
}

static void NTAPI on_exit(void *module, DWORD reason, void *reserved) {
    (void)module;
    (void)reserved;
    if (reason == DLL_PROCESS_DETACH) write_crash_log("");
}

#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:rqa_on_exit")
#pragma const_seg(".CRT$XLR")
extern const PIMAGE_TLS_CALLBACK rqa_on_exit;
const PIMAGE_TLS_CALLBACK rqa_on_exit = on_exit;
#pragma const_seg()

static LPTOP_LEVEL_EXCEPTION_FILTER filter_was;

static LONG WINAPI on_exception(EXCEPTION_POINTERS *exception) {
    char why[96];
    snprintf(why, sizeof why, "exception 0x%08lx at %p\n", exception->ExceptionRecord->ExceptionCode, exception->ExceptionRecord->ExceptionAddress);
    write_crash_log(why);
    return filter_was ? filter_was(exception) : EXCEPTION_CONTINUE_SEARCH;
}

// From here on, ending without disarming counts as a crash.
void rqa_crash_arm(void) {
    if (!kept) kept = VirtualAlloc(NULL, KEPT, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!kept) return;
    stderr_was = GetStdHandle(STD_ERROR_HANDLE);
    HANDLE write;
    if (CreatePipe(&stderr_read, &write, NULL, 65536)) {
        // Writing never waits for a reader, there's none until the end
        DWORD mode = PIPE_NOWAIT;
        SetNamedPipeHandleState(write, &mode, NULL, NULL);
        SetStdHandle(STD_ERROR_HANDLE, write);
    }
    filter_was = SetUnhandledExceptionFilter(on_exception);
    InterlockedExchange(&armed, 1);
}

void rqa_crash_disarm(void) { InterlockedExchange(&armed, 0); }
