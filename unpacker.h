#pragma once

#include "types.h"

namespace vmp {

	[[nodiscard]] result< bytes > unpack_pe( bytes original );

}
