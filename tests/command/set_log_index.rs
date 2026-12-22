/// Mark the log entries read so far as consumed
#[test]
fn set_log_index_test() {
    let client = crate::get_hsm_client();

    let log = client
        .get_log_entries()
        .unwrap_or_else(|err| panic!("error getting log entries: {err}"));

    // MockHsm's log is always empty, but still parses the command
    let index = log.entries.last().map_or(0, |entry| entry.item);

    client
        .set_log_index(index)
        .unwrap_or_else(|err| panic!("error setting log index: {err}"));
}
