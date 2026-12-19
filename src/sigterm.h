// Unix SIGTERM handoff. Only a published trace (TERM_READY) may be read.
#ifndef JL_SIGTERM_H
#define JL_SIGTERM_H

enum {
    TERM_IDLE, TERM_NORMAL, TERM_DURING_EXIT,
    TERM_SAMPLING, TERM_READY, TERM_REPORTING, TERM_CLEANUP, TERM_HELPER
};
extern _Atomic(int) jl_sigterm_state;
JL_DLLEXPORT void jl_enter_threaded_region(void);
void jl_wait_for_sigterm_owner(jl_task_t *ct);
void jl_wake_sigterm(void);
int jl_begin_sigterm_exit(jl_task_t *ct, int exitcode);
void jl_finish_sigterm_exit(void);
void jl_run_exit_hooks(jl_task_t *ct, int exitcode);

#endif
