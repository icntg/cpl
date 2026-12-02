# cpl
common python library

- `naion/` is the Python implementation of naion (`naion.py`), with its unit tests
  (`test_naion.py`) and with the cross-language test of the CSM protocol
  (`test/csm_test.py`).
  The protocol is specified in the ccl repository (`c/naion/PROTOCOL.md`). The C implementation is
  `c/naion` of ccl, and the Go implementation is the `naion` module of cgl.
  `csm_test.py` finds them in the sibling checkouts by default; `--c-dir`, `--go-dir`, `NAION_C_DIR`
  and `NAION_GO_DIR` name other directories.
- `identity/` is the Python implementation of base32x and of the ObjectId generator
  (`identity.py`), with its unit tests (`test_identity.py`) and with the cross-language test
  (`test/cross_test.py`).
  The C++ implementation is `cpp/utility/identity.hpp` of ccl, and the Go implementation is the
  `identity` module of cgl. `cross_test.py` builds the Go peer and the C++ peer when their tool
  chains are available, and it compares the three implementations on one machine. It finds the
  sibling checkouts by default; `--cgl-dir`, `--ccl-dir`, `IDENTITY_CGL_DIR` and `IDENTITY_CCL_DIR`
  name other directories.
