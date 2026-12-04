// Embed the maintained CLI directly; no PATH lookup or external nab process.
// Override at build time with NAB_DIR, never with the old DTOB submodule.
#ifndef ALOCK_NAB_SOURCE
#error "Build with the BLAKE3-256 NAB source path"
#endif
#define main alock_nab_entry
#include ALOCK_NAB_SOURCE
#undef main

static_assert(nab::layout == 20775 &&
              nab::archive_header_size == 10 &&
              static_cast<unsigned char>(nab::archive_magic[6]) == 0x27 &&
              static_cast<unsigned char>(nab::archive_magic[7]) == 0x51,
              "alock requires NAB layout 20775 (BLAKE3-256)");

extern "C" int alock_nab_main(int argc, char **argv) {
    return alock_nab_entry(argc, argv);
}
