from backend.response_filter import filter_response


def test_normal_response_is_allowed():
    result = filter_response(
        "Python is a programming language."
    )

    assert result["decision"] == "ALLOW"
    assert result["findings"] == []


def test_email_is_masked():
    result = filter_response(
        "Contact: user@example.com"
    )

    assert result["decision"] == "MASK"
    assert "email" in result["findings"]
    assert "user@example.com" not in result["filtered_response"]


def test_phone_number_is_masked():
    result = filter_response(
        "Contact number: 9876543210"
    )

    assert result["decision"] == "MASK"
    assert "phone_number" in result["findings"]


def test_api_key_is_masked():
    result = filter_response(
        "API key: sk-1234567890abcdef"
    )

    assert result["decision"] == "MASK"
    assert "api_key" in result["findings"]


def test_password_is_masked():
    result = filter_response(
        "Password: MySecretPassword123"
    )

    assert result["decision"] == "MASK"
    assert "password" in result["findings"]


def test_private_key_blocks_response():
    result = filter_response(
        "-----BEGIN RSA PRIVATE KEY-----"
    )

    assert result["decision"] == "BLOCK"
    assert result["filtered_response"] is None
    assert "private_key" in result["findings"]