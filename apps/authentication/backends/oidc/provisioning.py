"""AIOps+ 授权码登录的首次开户与姓名同步。只接收完成签名、受众及 nonce 校验的 ID Token。"""
from uuid import UUID

import requests
from django.db import IntegrityError, transaction

from orgs.models import Organization
from users.models import User
from .binding import client_secret, link, reserved

EXISTING_EMAIL = (
    '该邮箱已有 JumpServer 账号。请先使用原账号登录，在个人设置 → 安全设置 → '
    'AIOps+ 单点登录中完成绑定。'
)
CONFLICT = '账号信息冲突，请联系管理员核对 JumpServer 用户名和绑定关系。'
UNAVAILABLE = '开通 JumpServer 暂未完成，请重新尝试单点登录，或联系管理员。'


class ProvisionError(Exception):
    pass


def sync_name(user, claims):
    # 老用户尚未填写个人信息时，保留原名，避免用邮箱前缀覆盖真实姓名。
    name = (claims.get('name') or '').strip()
    if claims.get('aiops_profile') is True and name and len(name) <= 128 and name != user.name:
        user.name = name
        user.save(update_fields=['name'])


def select_username(user):
    local, domain = user.email.rsplit('@', 1)
    for candidate in (local, local + '.' + domain.split('.')[0]):
        if reserved(candidate) or User.objects.filter(username__iexact=candidate).exists():
            continue
        user.username = candidate
        if link(user) == 'available':
            return
    raise ProvisionError(CONFLICT)


@transaction.atomic
def create_account(subject, email, name):
    # 仅新账号使用中心的稳定 UUID。并发首次登录和回写中断后的重试沿用同一账号。
    user = User.objects.filter(pk=subject).first()
    if user:
        if user.source != User.Source.openid or user.email.casefold() != email or not user.is_valid:
            raise ProvisionError(CONFLICT)
        return user
    # email 为加密字段，数据库的原生唯一索引区分大小写。仅在首次开户时补查历史混合大小写邮箱。
    if any(addr.strip().casefold() == email for addr in User.objects.values_list('email', flat=True).iterator()):
        raise ProvisionError(EXISTING_EMAIL)
    user = User(id=subject, email=email, name=name, source=User.Source.openid)
    select_username(user)
    user.set_unusable_password()
    user.save(force_insert=True)
    Organization.default().add_member(user)
    return user


def provision(claims, access_token, nonce):
    email = (claims.get('email') or '').strip().casefold()
    name = (claims.get('name') or '').strip()
    if (not client_secret() or not access_token or not nonce or claims.get('email_verified') is not True
            or claims.get('aiops_profile') is not True or not name or len(name) > 128
            or email.count('@') != 1 or email.startswith('@') or claims.get('preferred_username')):
        raise ProvisionError(UNAVAILABLE)
    try:
        subject = UUID(claims['sub'])
        try:
            user = create_account(subject, email, name)
        except IntegrityError:
            # 同时开户的另一条请求可能刚刚提交了同一个 UUID 或相同前缀。
            user = create_account(subject, email, name)
        status = link(user, 'provision', access_token=access_token, nonce=nonce, subject=str(subject))
    except (requests.RequestException, ValueError, KeyError, IntegrityError) as exc:
        raise ProvisionError(UNAVAILABLE) from exc
    if status != 'bound':
        raise ProvisionError(CONFLICT)
    return user


def resolve_account(backend, request, id_token, claims, access_token, nonce):
    if claims.get('sub') != id_token['sub']:
        raise ProvisionError(CONFLICT)
    if id_token.get('aiops_provision') is True:
        return provision(id_token, access_token, nonce)
    if id_token.get('aiops_managed') is True:
        try:
            return User.objects.get(
                pk=id_token['sub'], username=id_token['preferred_username'], source=User.Source.openid,
            )
        except User.DoesNotExist as exc:
            raise ProvisionError(CONFLICT) from exc
    # 原有手动映射和自助绑定仍遵守仅允许已存在账号登录的全局设置。
    user, _ = backend.get_or_create_user_from_claims(request, claims)
    return user
