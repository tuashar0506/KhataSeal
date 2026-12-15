from scripts.keystore_demo import main


def test_password_protected_pkcs12(capsys):
    main()
    assert "wrong passphrase rejected" in capsys.readouterr().out
