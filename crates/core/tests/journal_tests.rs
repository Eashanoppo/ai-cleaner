//! Tests for `WriteAheadJournal::commit` and `Drop` tail-flush invariants (D2).

use std::time::Duration;

use ai_cleaner_core::store::journal::{JournalEntry, JournalPhase, WriteAheadJournal};
use tempfile::TempDir;

#[test]
fn pending_entries_are_flushed_on_drop() {
    let dir = TempDir::new().unwrap();
    let jpath = dir.path().join("journal.log");

    {
        let mut journal =
            WriteAheadJournal::open_with_group_policy(&jpath, 500, Duration::from_secs(30))
                .unwrap();

        assert!(!journal
            .enqueue(JournalEntry::with_batch(
                "op-1",
                "b-drop",
                dir.path().join("f1.js"),
                "aaaa1111",
                JournalPhase::Begin,
            ))
            .unwrap());
        assert!(!journal
            .enqueue(JournalEntry::with_batch(
                "op-1",
                "b-drop",
                dir.path().join("f1.js"),
                "aaaa1111",
                JournalPhase::Stored,
            ))
            .unwrap());
        assert!(!journal
            .enqueue(JournalEntry::with_batch(
                "op-1",
                "b-drop",
                dir.path().join("f1.js"),
                "aaaa1111",
                JournalPhase::Done,
            ))
            .unwrap());

        assert_eq!(journal.pending_count(), 3);
        // Intentionally drop WITHOUT calling commit().
    }

    let entries = WriteAheadJournal::read_all(&jpath).unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].phase, JournalPhase::Begin);
    assert_eq!(entries[1].phase, JournalPhase::Stored);
    assert_eq!(entries[2].phase, JournalPhase::Done);
}

#[test]
fn commit_makes_entries_visible_to_a_new_reader() {
    let dir = TempDir::new().unwrap();
    let jpath = dir.path().join("journal.log");

    let mut journal =
        WriteAheadJournal::open_with_group_policy(&jpath, 500, Duration::from_secs(30)).unwrap();

    journal
        .enqueue(JournalEntry::with_batch(
            "op-2",
            "b-commit",
            dir.path().join("f2.js"),
            "bbbb2222",
            JournalPhase::Begin,
        ))
        .unwrap();
    journal
        .enqueue(JournalEntry::with_batch(
            "op-2",
            "b-commit",
            dir.path().join("f2.js"),
            "bbbb2222",
            JournalPhase::Done,
        ))
        .unwrap();

    // Before commit, entries are buffered in memory.
    assert_eq!(journal.pending_count(), 2);

    let committed = journal.commit().unwrap();
    assert_eq!(committed, 2);
    assert_eq!(journal.pending_count(), 0);

    let entries = WriteAheadJournal::read_all(&jpath).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].op_id, "op-2");
    assert_eq!(entries[0].phase, JournalPhase::Begin);
    assert_eq!(entries[1].phase, JournalPhase::Done);
}

#[test]
fn commit_with_nothing_pending_is_a_noop() {
    let dir = TempDir::new().unwrap();
    let jpath = dir.path().join("journal.log");

    let mut journal = WriteAheadJournal::open(&jpath).unwrap();
    assert_eq!(journal.commit().unwrap(), 0);
    assert_eq!(journal.fsync_count(), 0);

    // Calling commit twice remains harmless and yields a valid empty journal.
    assert_eq!(journal.commit().unwrap(), 0);
    drop(journal);

    let entries = WriteAheadJournal::read_all(&jpath).unwrap();
    assert!(entries.is_empty());
}
