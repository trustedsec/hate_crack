"""Whether this hashcat applies ``-r`` rules in mask and hybrid attacks.

hashcat 8 (``ddf052b13``, 2026-09-20) runs rules in ``-a 1/3/6/7/12`` by
generating base candidates on the host. Earlier builds rejected ``-r`` there.
``--help`` shows no difference, so the probe asks ``--stdout`` directly: the
rule ``u`` over the mask ``ab`` must print ``AB``.
"""

from hate_crack import hashcat_paths


def supports_mask_rules(hcat_bin: str) -> bool:
    """True when *hcat_bin* applies ``-r`` to a ``-a 3`` mask."""
    return hashcat_paths.stdout_probe(hcat_bin, ("-a", "3", "ab"), "AB", rule="u")
