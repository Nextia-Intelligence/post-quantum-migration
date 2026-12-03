from harbor_ledger.__main__ import main


def test_token_issue_prints_a_jwt(capsys):
    main(["token", "issue"])
    assert capsys.readouterr().out.count(".") == 2


def test_webhook_sign(capsys):
    main(["webhook", "sign", "--invoice", "INV-2041"])
    out = capsys.readouterr().out
    assert "Harbor-Signature: t=" in out and '"invoice":"INV-2041"' in out
