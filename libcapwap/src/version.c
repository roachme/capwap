#include "version.h"

const char *cw_version_string(void)
{
    return CAPWAP_VERSION_STRING;
}

const char *cw_version_full(void)
{
    return CAPWAP_VERSION_STRING "+" CAPWAP_GIT_REV;
}
