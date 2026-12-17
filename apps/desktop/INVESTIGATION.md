# Investigation techniques

Open a case and select **More > Investigation techniques**. These are interactive techniques over the native case index, not ingestion workers. They never run a parser or modify evidence. Refresh after analysis. The scope includes all sources in the current case, regardless of the main results filter.

1. **Notebook**: select a file or artifact before opening the window, or pick a result in another technique and choose Open in notebook. Save the bookmark and optional note. Local notebook files live under `investigation-notebooks` in the data directory. They are not part of an evidence export or case archive. Treat these files as sensitive and manage their retention separately.
2. **Timeline**: explore dated evidence in UTC. File rows use modified time. An artifact's date is the timestamp supplied by its parser.
3. **Search**: use Boolean expressions and field filters over loaded file and artifact metadata. This is not an unallocated-space or full-content search.
4. **Conversations**: inspect supported message records and source-scoped threads. Similar names do not establish common identity.
5. **Graph**: explore candidate relationships and inspect the evidence used for each association.
6. **Similar images**: run perceptual hashing on relevant sources first. Compare indexed fingerprints; a small Hamming distance is not proof of identity.
7. **File history**: inspect available versions, deletion evidence and historical references. No missing file bytes are reconstructed by this view.
8. **Report**: add a title, examiner and summary, then export the saved bookmark list as HTML. Include notes only when appropriate. Choose a new file outside evidence storage. Use a browser's print dialog for PDF.

The snapshot reads up to 20,000 files and 20,000 artifacts. It omits attribute objects larger than 64 KiB or beyond the cumulative 48 MiB attribute budget and flags the snapshot as partial. Text previews are bounded. Individual views can have smaller display limits. No match is not proof of absence.
