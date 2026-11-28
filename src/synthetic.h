#pragma once

#include <vector>

#include "cr/catalog.h"

namespace cr {

// Deterministic, clearly-labeled synthetic observations for the SIM screen.
// No live radio is involved; records are flagged synthetic so they can never
// masquerade as captured evidence. This is the only dataset the firmware
// ships: no real networks, no credentials, no captures.
void push_synthetic_observations(std::vector<Observation>& out);

}  // namespace cr
