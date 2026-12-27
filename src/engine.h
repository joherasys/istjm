/* Does the network measurements and reports each one as it happens. */
#ifndef ISTJM_ENGINE_H
#define ISTJM_ENGINE_H
#include <wchar.h>
#include "judge.h"

typedef enum { STEP_BUSY, STEP_GOOD, STEP_BAD, STEP_INFO } StepState;

/* Called from worker threads. A later call with the same id updates that step. */
typedef void (*StepFn)(void *context, int id, StepState state, const char *name, const char *detail);

typedef struct {
    char host[256];   /* ASCII form */
    int port;         /* 0 if the user gave none */
    int is_ip;
} Target;

int engine_start(void);
/* NULL on success, otherwise a message for the user. */
const char *parse_target(const wchar_t *text, Target *target);
void target_text(const Target *target, char *out, size_t size);
void engine_check(const Target *target, StepFn step, void *context, Answer *answer);
/* For a site: its IP addresses and who runs the server. For an IP: the names behind it and who runs it.
   Up to three lines, separated by \r\n. */
void engine_identify(const Target *target, char *out, size_t size);
/* "Safaricom, Kenya", or "" if unknown. */
void engine_network(char *out, size_t size);

#endif
