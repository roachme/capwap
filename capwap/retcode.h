#ifndef CW_RETCODE_H
#define CW_RETCODE_H

/* TODO: this is not part of this module. Move it somewhere else.  */
/* Decoder outcome for a request message, per RFC 5415 §4.5.1.5.
 * CAPWAP_DECODE_OK        = well-formed and complete (all mandatory elements)
 * CAPWAP_DECODE_MISSING   = missing a mandatory message element (Result 20)
 * CAPWAP_DECODE_UNKNOWN   = contained an unrecognized message element (Result 21)
 * CAPWAP_DECODE_MALFORMED = structurally invalid; discard without responding */
typedef enum capwap_decode_result {
    CAPWAP_DECODE_OK = 0,
    CAPWAP_DECODE_MISSING,
    CAPWAP_DECODE_UNKNOWN,
    CAPWAP_DECODE_MALFORMED,
} capwap_decode_result_t;

#endif
