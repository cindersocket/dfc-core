// Runs the card readers of dfc-core along with a recorded session. The recording says
// what the reader of that day did. Ours is asked for the same and has to send the same
// frames, bit for bit, and to accept what the card answered.
//
// What a reader draws or is given comes from the recording: its challenge, recovered
// with the card's key, and the data it writes. A frame that no reader of ours sends, such
// as a damaged one, ends the pursuit until the card is selected again.
#pragma once

#include "dfc_gen4.h"
#include "dfc_mfc.h"
#include "dfc_mfu.h"

typedef struct {
    unsigned frames; // Requests that came out as recorded
    unsigned finished; // Operations that succeeded
    unsigned refused; // Operations the card refused, by code or by silence
    unsigned puzzled; // Answers the reader could not accept
    unsigned compared; // Data it returned, all as the card holds or sent it
    unsigned altered; // Answers that it refused once a bit of them was changed
} DfcFollowed;

typedef struct {
    // The card that takes the same frames. All but one are NULL.
    const DfcMfc* classic;
    const DfcMfu* ultralight;
    const DfcGen4* gen4;
} DfcFollowedCard;

void dfc_follower_start(DfcFollowedCard card);
// Before the card sees the request, and with what it answered.
void dfc_follower_request(const DfcTypeAFrame* request);
void dfc_follower_answer(const DfcTypeAFrame* answer);
// Totals since the program started, for one kind of card at a time.
DfcFollowed dfc_follower_take_totals(void);
