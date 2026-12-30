// Minimal compat surface of Cyanide beta-7's utils/process.h for TaskRop.
// RemoteCall.m only calls procmgr_task_thread_count_offset() (diagnostics);
// the compat implementation returns -1 (not calibrated), so the thread-count
// diagnostic degrades to the chain-head log as designed upstream.

#ifndef CYANIDE_PROCESS_COMPAT_H
#define CYANIDE_PROCESS_COMPAT_H

#include <stdint.h>
#include <stdbool.h>
#include <sys/types.h>

int procmgr_task_thread_count_offset(void);

#endif
