"""Failles trouvées lors de l'audit du 15/12 — chaque test vérifie qu'elle reste fermée."""
import re
from django.contrib.sessions.models import Session
from django.test import Client

from core.models import AuditLog, Invitation, User

from .conftest import PWD, staff_client

ORIGIN = {"HTTP_ORIGIN": "http://testserver"}


def test_A_cross_site_post_cannot_replace_victim_session(admin):
    """Une page piégée qui envoie un formulaire vers le site ne doit RIEN écrire : sinon le
    nouveau cookie de session écraserait celui de la victime (déconnexion forcée)."""
    r = Client(enforce_csrf_checks=True).post("/connexion/", {"email": "x"}, HTTP_ORIGIN="https://evil.example", HTTP_REFERER="https://evil.example/")
    assert r.status_code == 403 and "kl_session" not in r.cookies and "messages" not in r.cookies
    assert Session.objects.count() == 0


def test_B_secret_tokens_never_logged(link_factory, lead_dev, caplog):
    from core.services import create_password_reset_link

    link = link_factory()
    reset_token = create_password_reset_link(lead_dev).rstrip("/").rsplit("/", 1)[1]
    for path in (f"/i/{link.raw_token}/", f"/nouveau-mot-de-passe/{reset_token}/", f"/invitation/{reset_token}/"):
        Client(enforce_csrf_checks=True).post(path, {"nom": "x"}, **ORIGIN)
    journal = " ".join(a.detail for a in AuditLog.objects.all()) + " ".join(r.getMessage() for r in caplog.records)
    assert link.raw_token not in journal and reset_token not in journal
    assert "[jeton masqué]" in journal


def test_C_csrf_failures_cannot_flood_database(db):
    for i in range(60):
        Client(enforce_csrf_checks=True).post("/connexion/", {"email": f"a{i}@x"}, **ORIGIN)
    assert AuditLog.objects.count() <= 21 and Session.objects.count() <= 21


def test_D_profile_change_requires_password(client, lead_dev):
    staff_client(client, lead_dev)
    client.post("/dev/compte/", {"action": "profile", "full_name": "Pirate", "phone": "0166666666", "password": "faux"})
    lead_dev.refresh_from_db()
    assert lead_dev.phone != "+2290166666666" and lead_dev.full_name != "Pirate"


def test_E_password_change_revokes_pending_reset_links(client, lead_dev):
    from core.services import create_password_reset_link

    token = create_password_reset_link(lead_dev).rstrip("/").rsplit("/", 1)[1]
    staff_client(client, lead_dev)
    new = "Encore-Un-Mot-De-Passe-2026!"
    client.post("/dev/compte/", {"old": PWD, "password1": new, "password2": new})
    lead_dev.refresh_from_db()
    assert lead_dev.check_password(new)
    assert Client().get(f"/nouveau-mot-de-passe/{token}/").status_code == 404


def test_F_csrf_recovery_on_reset_page_returns_to_same_page(lead_dev):
    from core.services import create_password_reset_link

    url = create_password_reset_link(lead_dev)
    path = "/" + url.split("/", 3)[3]
    r = Client(enforce_csrf_checks=True).post(path, {"password1": "x"}, **ORIGIN)
    assert r.status_code == 302 and r["Location"].startswith(path + "?")


def test_H_2fa_guessing_capped_per_day(admin):
    from core.views.auth import OTP_DAILY_MAX

    c = Client()
    guesses = 0
    for _ in range(10):
        # le compteur de 5 min se remet à zéro, mais PAS le plafond de 24 h
        from core.utils import reset_rate
        reset_rate(f"otp:{admin.pk}")
        reset_rate(f"login-acc-ip:{admin.email}:127.0.0.1")
        reset_rate("login-ip:127.0.0.1")
        c.post("/connexion/", {"email": admin.email, "password": PWD})
        for i in range(6):
            r = c.post("/connexion/code/", {"code": f"{(guesses * 7919) % 999999:06d}"})
            if r.status_code == 200:
                guesses += 1
    assert guesses <= OTP_DAILY_MAX
    assert AuditLog.objects.filter(action="otp_locked_24h").exists()


def test_I_password_alone_cannot_enroll_2fa(admin, lead_dev):
    User.objects.filter(pk=admin.pk).update(totp_confirmed=False, totp_secret="")
    attacker = Client()
    attacker.post("/connexion/", {"email": admin.email, "password": PWD})
    r = attacker.get("/connexion/code/")
    assert r.status_code == 403 and "<svg" not in r.content.decode().split("Demandez")[0][-50:]
    assert "Protégez votre compte" not in r.content.decode()
    assert attacker.get("/espace/").status_code == 302


def test_I_totp_reset_link_allows_enrollment_once(client, lead_dev, admin):
    staff_client(client, lead_dev)
    client.post(f"/dev/administrateur/{admin.pk}/action/", {"action": "reset_2fa"})
    page = client.get("/dev/administrateur/").content.decode()
    token = re.search(r"/nouveau-code/([\w\-]+)/", page).group(1)
    admin.refresh_from_db()
    assert not admin.totp_confirmed
    victim = Client()
    assert "Configurer mon nouveau code" in victim.get(f"/nouveau-code/{token}/").content.decode()  # l'aperçu WhatsApp ne grille rien
    victim.post(f"/nouveau-code/{token}/")
    victim.post("/connexion/", {"email": admin.email, "password": PWD})
    page = victim.get("/connexion/code/").content.decode()
    assert "Protégez votre compte" in page  # le vrai propriétaire peut configurer son code
    assert Client().post(f"/nouveau-code/{token}/").status_code == 404  # usage unique


def test_invitation_still_allows_first_enrollment(lead_dev):
    from datetime import timedelta

    from django.utils import timezone

    from core import crypto

    token = "tok-" + "z" * 30
    Invitation.objects.create(kind="sub_dev", email="new@t.bj", roles=["audit"], token_hash=crypto.token_hash(token),
                              created_by=lead_dev, expires_at=timezone.now() + timedelta(hours=1))
    c = Client()
    c.post(f"/invitation/{token}/", {"full_name": "N", "email": "new@t.bj", "password1": "Un-Mot-De-Passe-Long-2026", "password2": "Un-Mot-De-Passe-Long-2026"})
    assert "Protégez votre compte" in c.get("/connexion/code/").content.decode()


def test_J_deactivated_link_shows_no_children(link_factory):
    from core.views.public import _create_registration

    from .conftest import CHILD

    link = link_factory()
    _create_registration(link, {**CHILD, "nom": "SECRET", "parent_phone": "+2290197000000"})
    link.is_active = False
    link.save()
    assert "SECRET" not in Client().get(f"/i/{link.raw_token}/").content.decode()


def test_K_no_personal_data_or_secret_readable_in_session_table(link_factory, lead_dev, admin, client):
    """Les sessions sont seulement encodées par Django : tout ce qui est sensible y est chiffré."""
    from django.contrib.sessions.models import Session

    from .conftest import CHILD

    link = link_factory()
    fam = Client()
    fam.post(f"/i/{link.raw_token}/", CHILD)
    other = link_factory()
    staff_client(client, lead_dev)
    client.post(f"/dev/liens/{other.pk}/regenerer/")
    client.post(f"/dev/comptes/{admin.pk}/mot-de-passe/")
    raw = " ".join(str(s.get_decoded()) for s in Session.objects.all())
    for secret in ("Rosine Hounsou", "Paroisse Akpakpa", "/i/", "/nouveau-mot-de-passe/", "MARIE"):
        assert secret not in raw, secret
    # et tout reste fonctionnel
    assert "/i/" in client.get(f"/dev/liens/{other.pk}/").content.decode()
    assert 'value="Rosine Hounsou"' in fam.get(f"/i/{link.raw_token}/").content.decode()
