#pragma once

#include <filesystem>

#include "types.h"

namespace vmp {

	[[nodiscard]] result< bytes > read_file ( const std::filesystem::path& path );
	[[nodiscard]] result< void  > write_file( const std::filesystem::path& path, byte_view data );

}
