"""hate_crack.mask_rules: can this hashcat apply -r outside -a 0?"""

from hate_crack import hashcat_paths, mask_rules


def test_probe_asks_for_an_uppercased_mask(monkeypatch):
    seen = {}

    def fake(hcat_bin, args, expected, rule=None):
        seen.update(bin=hcat_bin, args=args, expected=expected, rule=rule)
        return True

    monkeypatch.setattr(hashcat_paths, "stdout_probe", fake)
    assert mask_rules.supports_mask_rules("hashcat") is True
    assert seen == {
        "bin": "hashcat",
        "args": ("-a", "3", "ab"),
        "expected": "AB",
        "rule": "u",
    }


def test_probe_false(monkeypatch):
    monkeypatch.setattr(hashcat_paths, "stdout_probe", lambda *a, **k: False)
    assert mask_rules.supports_mask_rules("hashcat") is False
