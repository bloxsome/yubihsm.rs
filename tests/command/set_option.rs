use yubihsm::{command, AuditOption};

/// Set the auditing options for a particular command
#[test]
fn command_audit_options_test() {
    let client = crate::get_hsm_client();
    let command_type = command::Code::Echo;

    for audit_option in &[AuditOption::On, AuditOption::Off] {
        client
            .set_command_audit_option(command_type, *audit_option)
            .unwrap_or_else(|err| panic!("error setting {command_type:?} audit option: {err}"));

        let hsm_option = client
            .get_command_audit_option(command_type)
            .unwrap_or_else(|err| panic!("error getting {command_type:?} audit option: {err}"));

        assert_eq!(hsm_option, *audit_option);
    }
}

/// Configure the "force audit" option setting
// TODO(tarcieri): clear audit log when tests start. See notes on PR#185
#[test]
#[ignore]
fn force_audit_option_test() {
    let client = crate::get_hsm_client();

    // Make sure we've consumed the latest log data or else forced auditing
    // will prevent the tests from completing
    let audit_logs = client
        .get_log_entries()
        .unwrap_or_else(|err| panic!("error getting audit logs: {err}"));

    if let Some(last_entry) = audit_logs.entries.last() {
        client
            .set_log_index(last_entry.item)
            .unwrap_or_else(|err| panic!("error setting audit log position: {err}"));
    }

    for audit_option in &[AuditOption::On, AuditOption::Off] {
        client
            .set_force_audit_option(*audit_option)
            .unwrap_or_else(|err| panic!("error setting force option: {err}"));

        let hsm_option = client
            .get_force_audit_option()
            .unwrap_or_else(|err| panic!("error getting force option: {err}"));

        assert_eq!(hsm_option, *audit_option);
    }
}

/// Configure the FIPS option. Only run against MockHsm, as changing this
/// setting on a real device affects which algorithms it allows.
#[cfg(feature = "mockhsm")]
#[test]
fn fips_option_test() {
    use yubihsm::Client;

    // Use a separate device so other tests don't see the option change
    let client =
        Client::open(crate::create_mockhsm_connector(), Default::default(), false).unwrap();

    assert_eq!(client.get_fips_option().unwrap(), AuditOption::Off);

    for option in [AuditOption::On, AuditOption::Off] {
        client.set_fips_option(option).unwrap();
        assert_eq!(client.get_fips_option().unwrap(), option);

        // The other global option is unaffected
        assert_eq!(client.get_force_audit_option().unwrap(), AuditOption::Off);
    }
}
