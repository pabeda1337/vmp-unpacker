#pragma once

#include <cstddef>
#include <limits>

#include "types.h"

namespace vmp {

	// Decode at most `limit` bytes. The block header does not carry a size, so
	// without the cap a corrupt or hostile stream could expand without bound.
	// If `eof_out` is non-null, it is set true iff the stream ended cleanly
	// (LZMA_STREAM_END) within `limit`.
	[[nodiscard]] result< bytes > decompress_lzma( byte_view props, byte_view compressed,
	                                               std::size_t limit = std::numeric_limits< std::size_t >::max( ),
	                                               bool* eof_out = nullptr );

	// Reports whether `compressed` starts a stream that decodes far enough to be
	// worth trusting. Blocks shorter than the probe still count, as long as they
	// ended cleanly. Used to confirm a candidate v3.9+ PACKER_INFO really decodes.
	[[nodiscard]] bool probe_lzma( byte_view props, byte_view compressed ) noexcept;

}
