use beebeeb_uniffi::{NativeClientConfiguration, NativeClientHandle, RuntimeProfile, SignupConfiguration};

#[test]
fn acknowledge_recovery_kit_saved_needs_the_kit_and_wipes_the_phrase() {
    let client = NativeClientHandle::new(
        NativeClientConfiguration {
            api_base: "http://127.0.0.1:1".into(),
            client_name: "test".into(),
            client_version: "0".into(),
            app_id: "io.beebeeb.test".into(),
            keychain_service: "io.beebeeb.test".into(),
            keychain_access_group: String::new(),
            runtime_profile: RuntimeProfile::Lightweight,
        },
        None,
    )
    .unwrap();
    let signup = client
        .auth()
        .signup(
            "person@example.test".into(),
            SignupConfiguration {
                minimum_password_length: 12,
                email_verification_required: false,
                verify_word_count: 3,
                breach_required: false,
                breach_fail_open: false,
            },
        )
        .unwrap();
    assert!(signup.acknowledge_recovery_kit_saved().is_err());
    signup.begin_recovery_kit().unwrap();
    signup.mark_recovery_pdf_saved().unwrap();
    assert!(signup.acknowledge_recovery_kit_saved().is_err());
    signup.mark_recovery_text_saved().unwrap();
    signup.acknowledge_recovery_kit_saved().unwrap();
    assert!(signup.begin_recovery_kit().is_err());
}
