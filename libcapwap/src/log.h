#ifndef CW_COMMON_LOG_H
#define CW_COMMON_LOG_H

#include <stdbool.h>

#define CW_LOG_INIT(__PROGRAM__) cw_log_init(__PROGRAM__)

#define CW_LOG_EM(fmt, ...) cw_log_emerg(fmt, ##__VA_ARGS__)
#define CW_LOG_A(fmt, ...) cw_log_alert(fmt, ##__VA_ARGS__)
#define CW_LOG_C(fmt, ...) cw_log_crit(fmt, ##__VA_ARGS__)
#define CW_LOG_E(fmt, ...) cw_log_error(fmt, ##__VA_ARGS__)
#define CW_LOG_W(fmt, ...) cw_log_warning(fmt, ##__VA_ARGS__)
#define CW_LOG_N(fmt, ...) cw_log_notice(fmt, ##__VA_ARGS__)
#define CW_LOG_I(fmt, ...) cw_log_info(fmt, ##__VA_ARGS__)
#define CW_LOG_D(fmt, ...) cw_log_debug(fmt, ##__VA_ARGS__)

#define CW_LOG_P(fmt, ...) cw_log_prompt(fmt, ##__VA_ARGS__)


void cw_log_init(const char *program);
bool cw_debug_enabled(void); /* true when CW_LOG_D output is enabled */
int cw_log_emerg(const char *fmt, ...);
int cw_log_alert(const char *fmt, ...);
int cw_log_crit(const char *fmt, ...);
int cw_log_error(const char *fmt, ...);
int cw_log_warning(const char *fmt, ...);
int cw_log_notice(const char *fmt, ...);
int cw_log_info(const char *fmt, ...);
int cw_log_debug(const char *fmt, ...);
int cw_log_prompt(const char *fmt, ...);

#endif
