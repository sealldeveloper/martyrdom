# `org.martyrdom.memory-psscan`

Native Rust `martyrdom.plugin/v1` data-source technique for `memory-dump` sources. Performs offline Windows `KDBG` active-process-list walking (`pslist`), `Proc` pool-tag `_EPROCESS` scanning (`psscan`), DKOM cross-view hidden-process detection (`psxview`), `Thre` thread correlation (`thrdscan`), per-process DTB user-space page extraction, plus Minidump (`MDMP`) and `KUSER_SHARED_DATA` process identification.
