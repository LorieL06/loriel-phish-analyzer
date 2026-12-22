from __future__ import annotations

import json

import pytest

from phish_analyzer.brands import (
    Brand,
    BrandMatcher,
    decode_label,
    distance_budget,
    edit_distance,
    fold,
    load_brands,
    skeleton,
)


def test_fold_handles_turkish_and_confusables():
    assert fold("ŞİFRE Güncelle") == "sifre guncelle"
    assert fold("\u0440\u0430ypal") == "paypal"
    assert fold("garantı") == "garanti"


def test_skeleton_maps_ascii_lookalikes():
    assert skeleton("rnicrosoft") == skeleton("microsoft")
    assert skeleton("paypa1") == skeleton("paypal")
    assert skeleton("g00gle") == skeleton("google")


@pytest.mark.parametrize(
    ("first", "second", "expected"),
    [
        ("akbank", "akbank", 0),
        ("akbank", "akbnak", 1),
        ("akbank", "akbannk", 1),
        ("", "abc", 3),
        ("abc", "", 3),
    ],
)
def test_edit_distance(first, second, expected):
    assert edit_distance(first, second) == expected


def test_distance_budget():
    assert distance_budget("dhl") == 0
    assert distance_budget("apple") == 0
    assert distance_budget("akbank") == 1
    assert distance_budget("hepsiburada") == 2


@pytest.mark.parametrize(
    ("host", "kind", "brand"),
    [
        ("secure.akbannk.example.net", "lookalike", "Akbank"),
        ("akbnak.example.net", "lookalike", "Akbank"),
        ("xn--pypal-4ve.example.com", "homograph", "PayPal"),
        ("garanti-bbva-guvenlik.example.net", "brand-in-domain", "Garanti BBVA"),
        ("e-devlet.example.net", "brand-in-domain", "e-Devlet"),
        ("paypa1.example.org", "lookalike", "PayPal"),
        ("rnicrosoft.example.com", "lookalike", "Microsoft"),
        ("trendyolkampanya.example.com", "brand-in-domain", "Trendyol"),
        ("garantı.example.com", "homograph", "Garanti BBVA"),
    ],
)
def test_match_host_detects_lookalikes(matcher, host, kind, brand):
    hit = matcher.match_host(host)
    assert hit is not None
    assert hit.kind == kind
    assert hit.brand.name == brand


@pytest.mark.parametrize(
    "host",
    [
        "www.example.com",
        "www.garantibbva.com.tr",
        "online.akbank.com",
        "apply.example.com",
        "turkiye.example.net",
        "pineapple.example.com",
        "192.0.2.1",
        "",
    ],
)
def test_match_host_ignores_safe_hosts(matcher, host):
    assert matcher.match_host(host) is None


def test_official_brand(matcher):
    assert matcher.official_brand("giris.turkiye.gov.tr").name == "e-Devlet"
    assert matcher.official_brand("evilturkiye.gov.tr") is None
    assert matcher.official_brand("") is None


def test_brand_in_text(matcher):
    assert matcher.brand_in_text("PayPal Service").name == "PayPal"
    assert matcher.brand_in_text("E-Devlet Kapısı").name == "e-Devlet"
    assert matcher.brand_in_text("edevlet bildirim").name == "e-Devlet"
    assert matcher.brand_in_text("Example Weekly") is None


def test_decode_label():
    assert decode_label("xn--pypal-4ve") == "p\u0430ypal"
    assert decode_label("plain") == "plain"
    assert decode_label("xn--zz-bad") == "xn--zz-bad"


def test_load_brands_from_file(tmp_path):
    path = tmp_path / "brands.json"
    path.write_text(
        json.dumps(
            {
                "brands": [
                    {"name": "Contoso", "domains": ["contoso.example"]},
                    {"name": "Fabrikam", "domains": [], "keywords": ["Fabrikam"]},
                    {"name": "Lonely"},
                ]
            }
        ),
        encoding="utf-8",
    )
    brands = load_brands(path)
    assert brands[0].keywords == ("contoso",)
    assert brands[1].keywords == ("fabrikam",)
    assert brands[2].keywords == ("lonely",)
    custom = BrandMatcher(brands)
    assert custom.match_host("contos0.example.net").brand.name == "Contoso"


def test_load_brands_accepts_plain_list(tmp_path):
    path = tmp_path / "list.json"
    path.write_text(json.dumps([{"name": "Solo", "domains": ["solo.example"], "keywords": ["solo"]}]))
    assert load_brands(path) == [Brand("Solo", ("solo.example",), ("solo",))]


def test_default_brand_list_has_turkish_examples():
    names = {brand.name for brand in load_brands()}
    assert {"Garanti BBVA", "Akbank", "e-Devlet", "PayPal"} <= names
