/* Developer tool: runs the real engine in a terminal. Not part of the installed app. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include "../src/engine.h"

static void show(void *context, int id, StepState state, const char *name, const char *detail) {
    (void)context; (void)id;
    if (state != STEP_BUSY) printf("  [%s] %-42s %s\n", state == STEP_GOOD ? "ok" : state == STEP_BAD ? "--" : "  ", name, detail);
}

int wmain(int argc, wchar_t **argv) {
    SetConsoleOutputCP(CP_UTF8);
    if (!engine_start()) return 1;
    char where[200];
    engine_network(where, sizeof where);
    printf("Testing from: %s\n", where);
    for (int i = 1; i < argc; i++) {
        Target target;
        Answer a;
        const char *error = parse_target(argv[i], &target);
        printf("\n%ls\n", argv[i]);
        if (error) { printf("  %s\n", error); continue; }
        char who[600];
        engine_identify(&target, who, sizeof who);
        printf("%s\n", who);
        if (getenv("ISTJM_LOOKUP_ONLY")) continue;
        ULONGLONG start = GetTickCount64();
        engine_check(&target, show, NULL, &a);
        printf("  => %s (%.1f s)\n     %s\n     %s\n", a.title, (double)(GetTickCount64() - start) / 1000, a.why, a.advice);
    }
    return 0;
}
