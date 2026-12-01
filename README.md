# cpl
common python library

- `naion/` is the Python implementation of naion (`naion.py`), with its unit tests
  (`test/test_naion.py`) and with the cross-language test of the CSM protocol
  (`test/csm_test.py`).
  The protocol is specified in the ccl repository (`c/naion/PROTOCOL.md`). The C implementation is
  `c/naion` of ccl, and the Go implementation is the `naion` module of cgl.
  `csm_test.py` finds them in the sibling checkouts by default; `--c-dir`, `--go-dir`, `NAION_C_DIR`
  and `NAION_GO_DIR` name other directories.
