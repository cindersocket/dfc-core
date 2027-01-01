package com.cindersocket.dfc;

/**
 * How a card differs from the EV2 and EV3 rules that {@link DfcReader} follows. A new reader
 * assumes neither difference.
 *
 * @param keepsSessionAfterDelete whether the card's own key stays logged in after it has deleted
 *     an application, as on an EV1
 * @param nonFirstResetsCommandCounter whether an EV2 NonFirst login starts the command counter
 *     again
 */
public record
    DfcReaderCard(boolean keepsSessionAfterDelete, boolean nonFirstResetsCommandCounter) {}
