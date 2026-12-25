#pragma once

#include <stdint.h>
#include <string.h>

#include "cmac_internal.h"

// tiny-crypto-c pads the final block itself. For AN10922's already padded
// input, recover the unpadded length before feeding its streaming CMAC.
static inline bool dfc_cmac_tiny_input_length(
    const DfcCryptoSegment* segments,
    size_t segment_count,
    size_t block_size,
    DfcCmacFinalMode mode,
    size_t* input_length) {
    if((segment_count && !segments) ||
       (mode != DfcCmacFinalStandard && mode != DfcCmacFinalPrePadded))
        return false;
    size_t total = 0;
    for(size_t i = 0; i < segment_count; i++) {
        if((segments[i].length && !segments[i].data) || total > SIZE_MAX - (block_size - 1) ||
           segments[i].length > SIZE_MAX - total - (block_size - 1))
            return false;
        total += segments[i].length;
    }
    if(mode == DfcCmacFinalPrePadded) {
        if(total == 0 || total % block_size != 0) return false;
        uint8_t last[16] = {0};
        size_t offset = 0;
        for(size_t i = 0; i < segment_count; i++) {
            if(segments[i].length == 0) continue;
            size_t start = offset;
            size_t end = start + segments[i].length;
            if(end > total - block_size) {
                size_t copy_start = start > total - block_size ? start : total - block_size;
                memcpy(
                    last + copy_start - (total - block_size),
                    segments[i].data + copy_start - start,
                    end - copy_start);
            }
            offset = end;
        }
        size_t marker = block_size;
        while(marker && last[marker - 1] == 0)
            marker--;
        if(marker == 0 || last[marker - 1] != 0x80) return false;
        total -= block_size - marker + 1;
    }
    *input_length = total;
    return true;
}
