// Tells scripts/find-cut-points.py which branches of the core one step went through.
// Linked into a library built with -fsanitize-coverage=trace-pc-guard, never shipped.
#include <stdint.h>
#include <string.h>

#define MAXIMUM_EDGES 65536u

static uint32_t edge_count;
static uint8_t hit[MAXIMUM_EDGES];

void __sanitizer_cov_trace_pc_guard_init(uint32_t* start, uint32_t* stop);
void __sanitizer_cov_trace_pc_guard(uint32_t* guard);
void dfc_edges_reset(void);
uint64_t dfc_edges_hash(void);

void __sanitizer_cov_trace_pc_guard_init(uint32_t* start, uint32_t* stop) {
    if(start == stop || *start != 0) return;
    while(start < stop && edge_count + 1 < MAXIMUM_EDGES)
        *start++ = ++edge_count;
}

void __sanitizer_cov_trace_pc_guard(uint32_t* guard) {
    hit[*guard] = 1;
}

void dfc_edges_reset(void) {
    memset(hit, 0, edge_count + 1);
}

// The same edges give the same value, whatever order or number of times they were taken.
uint64_t dfc_edges_hash(void) {
    uint64_t hash = 0xCBF29CE484222325u;
    for(uint32_t edge = 1; edge <= edge_count; edge++) {
        if(!hit[edge]) continue;
        hash = (hash ^ edge) * 0x100000001B3u;
        hash ^= hash >> 29;
    }
    return hash;
}
