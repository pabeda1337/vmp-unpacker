#pragma once

#include "types.h"

namespace vmp {

	[[nodiscard]] result< bytes > decompress_lzma( byte_view props, byte_view compressed );

}
