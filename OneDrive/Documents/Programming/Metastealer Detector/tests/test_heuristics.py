from engine.heuristics import evaluate_process, is_similar, normalize_path


def proc(name, path, parent=None):
    return {"name": name, "path": path, "parent_name": parent}


def test_legit_svchost_scores_zero():
    p = proc("svchost.exe", r"C:\Windows\System32\svchost.exe", "services.exe")
    assert evaluate_process(p) == (0, [])


def test_legit_svchost_other_drive_and_syswow64():
    assert evaluate_process(proc("svchost.exe", r"D:\Windows\SysWOW64\svchost.exe", "services.exe"))[0] == 0


def test_system_process_wrong_path():
    score, reasons = evaluate_process(proc("svchost.exe", r"C:\Users\bob\AppData\Local\Temp\svchost.exe", "services.exe"))
    assert score >= 7
    assert any("unexpected path" in r for r in reasons)


def test_endswith_trick_is_rejected():
    # Old endswith() check would have accepted this.
    p = proc("svchost.exe", r"C:\evil\C:\Windows\System32\svchost.exe", "services.exe")
    assert evaluate_process(p)[0] >= 5


def test_wrong_parent():
    score, reasons = evaluate_process(proc("lsass.exe", r"C:\Windows\System32\lsass.exe", "cmd.exe"))
    assert score == 4
    assert any("parent" in r for r in reasons)


def test_unknown_parent_is_not_penalised():
    assert evaluate_process(proc("lsass.exe", r"C:\Windows\System32\lsass.exe", None))[0] == 0


def test_template_dir_is_not_temp():
    assert evaluate_process(proc("app.exe", r"C:\Program Files\Template\app.exe"))[0] == 0


def test_chrome_in_appdata_programs_not_flagged():
    assert evaluate_process(proc("chrome.exe", r"C:\Users\bob\AppData\Local\Programs\Chrome\chrome.exe"))[0] == 0


def test_temp_dir_flagged_but_below_default_threshold():
    score, _ = evaluate_process(proc("tool.exe", r"C:\Users\bob\AppData\Local\Temp\tool.exe"))
    assert score == 2


def test_leetspeak_spoof():
    assert is_similar("svch0st.exe")[0]
    assert is_similar("1sass.exe")[0]


def test_cyrillic_spoof():
    assert is_similar("svh\u043est.exe")[0] or is_similar("sv\u0441host.exe")[0]
    assert is_similar("sv\u0441host.exe") == (True, "svchost.exe", 100)


def test_rn_for_m_trick():
    assert is_similar("dwrn.exe")[0]


def test_genuine_names_not_spoofs():
    for n in ["svchost.exe", "lsass.exe", "winlogon.exe", "wininit.exe", "services.exe", "chrome.exe", "notepad.exe"]:
        assert not is_similar(n)[0], n


def test_double_extension():
    score, reasons = evaluate_process(proc("invoice.pdf.exe", r"C:\Users\bob\Downloads\invoice.pdf.exe"))
    assert score >= 5
    assert "Double file extension" in reasons


def test_unreadable_path_is_low_weight():
    assert evaluate_process({"name": "x.exe", "path": None, "parent_name": None})[0] == 1


def test_normalize_path():
    assert normalize_path("C:/Windows//System32/../System32/SVCHOST.exe") == r"\windows\system32\svchost.exe"
