

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os
from dataclasses import dataclass, field
from typing import Optional, Tuple, Dict
import base64


# Солі для різних етапів деривації ключів
MASTER_DERIVATION_CONTEXT = b"PFS-MasterKey-v1"
CHAIN_DERIVATION_CONTEXT = b"PFS-ChainStep-v1"
MESSAGE_DERIVATION_CONTEXT = b"PFS-MessageKey-v1"


def _create_ephemeral_keypair():
    """Створити нову пару ефемерних ключів ECDH"""
    return ec.generate_private_key(ec.SECP256R1())


def _compute_ecdh_secret(my_private, their_public) -> bytes:
    """Обчислити спільний секрет через ECDH"""
    return my_private.exchange(ec.ECDH(), their_public)


def _evolve_master_secret(current_master: bytes, ecdh_output: bytes) -> Tuple[bytes, bytes]:
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=64,
        salt=current_master,
        info=MASTER_DERIVATION_CONTEXT
    ).derive(ecdh_output)
    
    return derived[:32], derived[32:]


def _advance_chain(chain_secret: bytes) -> Tuple[bytes, bytes]:
    """
    Крок симетричного ланцюга: генерує наступний ланцюговий ключ та ключ повідомлення
    
    Повертає: (наступний_ланцюговий_ключ, ключ_повідомлення)
    """
    next_chain = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=CHAIN_DERIVATION_CONTEXT
    ).derive(chain_secret)
    
    msg_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=MESSAGE_DERIVATION_CONTEXT
    ).derive(chain_secret)
    
    return next_chain, msg_key


def _seal_payload(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Зашифрувати дані з використанням AES-GCM"""
    iv = os.urandom(12)
    cipher = AESGCM(key)
    encrypted = cipher.encrypt(iv, plaintext, aad)
    return iv + encrypted


def _unseal_payload(key: bytes, sealed_data: bytes, aad: bytes = b"") -> bytes:
    """Розшифрувати дані з використанням AES-GCM"""
    iv = sealed_data[:12]
    ciphertext = sealed_data[12:]
    cipher = AESGCM(key)
    return cipher.decrypt(iv, ciphertext, aad)


def _export_pubkey(private_key) -> bytes:
    """Експортувати публічний ключ у PEM формат"""
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _import_pubkey(pem_bytes: bytes):
    """Імпортувати публічний ключ з PEM формату"""
    return serialization.load_pem_public_key(pem_bytes)


def _pubkey_to_bytes(public_key) -> bytes:
    """Конвертувати об'єкт публічного ключа в байти"""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )


@dataclass
class SecureSessionState:
    """Стан захищеної сесії з PFS"""
    
    # Асиметричні ключі
    my_ephemeral: object = None      # Наша поточна пара ключів
    peer_ephemeral: object = None    # Публічний ключ співрозмовника
    
    # Майстер-секрет (еволюціонує з часом)
    master_secret: bytes = None
    
    # Ланцюгові ключі для кожного напрямку
    outbound_chain: bytes = None
    inbound_chain: bytes = None
    
    # Лічильники повідомлень
    msgs_sent: int = 0
    msgs_received: int = 0
    
    # Довжина попереднього вихідного ланцюга
    prior_outbound_len: int = 0
    
    # Кеш ключів для пропущених повідомлень: {(key_id, номер): ключ}
    missed_msg_keys: Dict[Tuple[str, int], bytes] = field(default_factory=dict)
    
    # Максимум кешованих ключів
    MAX_CACHED_KEYS: int = 100


class ForwardSecureChannel:
    
    def __init__(self):
        self._state = SecureSessionState()
        self._ready = False
    
    def setup_as_initiator(self, initial_secret: bytes, peer_pubkey) -> bytes:
        """
        Налаштувати канал як ініціатор з'єднання
        
        Args:
            initial_secret: Початковий спільний секрет (з попереднього обміну)
            peer_pubkey: Публічний ключ співрозмовника
            
        Returns:
            Наш публічний ключ для надсилання співрозмовнику
        """
        self._state.my_ephemeral = _create_ephemeral_keypair()
        self._state.peer_ephemeral = peer_pubkey
        
        # Виконуємо ECDH та ініціалізуємо ключі
        shared = _compute_ecdh_secret(self._state.my_ephemeral, peer_pubkey)
        self._state.master_secret, self._state.outbound_chain = _evolve_master_secret(initial_secret, shared)
        
        self._state.msgs_sent = 0
        self._state.msgs_received = 0
        self._ready = True
        
        return _export_pubkey(self._state.my_ephemeral)
    
    def setup_as_responder(self, initial_secret: bytes, my_keypair) -> None:
        """
        Налаштувати канал як відповідач
        
        Args:
            initial_secret: Початковий спільний секрет
            my_keypair: Наша пара ключів (яку ініціатор вже використав)
        """
        self._state.my_ephemeral = my_keypair
        self._state.master_secret = initial_secret
        
        self._state.msgs_sent = 0
        self._state.msgs_received = 0
        self._ready = True
    
    def encrypt_message(self, text: str) -> dict:
        """
        Зашифрувати повідомлення з PFS
        
        Returns:
            Словник з зашифрованим повідомленням та метаданими
        """
        if not self._ready:
            raise RuntimeError("Канал не ініціалізовано")
        
        # Крок ланцюга - отримуємо ключ для цього повідомлення
        self._state.outbound_chain, msg_key = _advance_chain(self._state.outbound_chain)
        
        # Шифруємо
        sealed = _seal_payload(msg_key, text.encode())
        
        # Формуємо пакет
        packet = {
            "dh_public": base64.b64encode(_export_pubkey(self._state.my_ephemeral)).decode(),
            "counter": self._state.msgs_sent,
            "prev_chain_length": self._state.prior_outbound_len,
            "ciphertext": base64.b64encode(sealed).decode()
        }
        
        self._state.msgs_sent += 1
        
        return packet
    
    def decrypt_message(self, packet: dict) -> str:
        """
        Розшифрувати повідомлення
        
        Args:
            packet: Словник з зашифрованим повідомленням
            
        Returns:
            Розшифрований текст
        """
        if not self._ready:
            raise RuntimeError("Канал не ініціалізовано")
        
        peer_key_bytes = base64.b64decode(packet["dh_public"])
        peer_key = _import_pubkey(peer_key_bytes)
        seq_num = packet["counter"]
        sealed = base64.b64decode(packet["ciphertext"])
        
        # Перевіряємо кеш пропущених повідомлень
        key_fingerprint = base64.b64encode(peer_key_bytes[:32]).decode()
        cache_key = (key_fingerprint, seq_num)
        
        if cache_key in self._state.missed_msg_keys:
            msg_key = self._state.missed_msg_keys.pop(cache_key)
            return _unseal_payload(msg_key, sealed).decode()
        
        # Перевіряємо чи потрібен крок асиметричного обміну
        current_peer_bytes = None
        if self._state.peer_ephemeral:
            current_peer_bytes = _pubkey_to_bytes(self._state.peer_ephemeral)
        
        if current_peer_bytes != peer_key_bytes:
            # Кешуємо ключі попереднього ланцюга
            if self._state.inbound_chain:
                self._cache_skipped_keys(self._state.msgs_received, packet.get("prev_chain_length", 0))
            
            # Крок асиметричного обміну
            self._perform_key_rotation(peer_key)
        
        # Кешуємо ключі поточного ланцюга до seq_num
        self._cache_skipped_keys(self._state.msgs_received, seq_num)
        
        # Крок симетричного ланцюга
        self._state.inbound_chain, msg_key = _advance_chain(self._state.inbound_chain)
        self._state.msgs_received += 1
        
        return _unseal_payload(msg_key, sealed).decode()
    
    def _perform_key_rotation(self, new_peer_key):
        """Виконати ротацію асиметричних ключів"""
        self._state.prior_outbound_len = self._state.msgs_sent
        self._state.msgs_sent = 0
        self._state.msgs_received = 0
        
        self._state.peer_ephemeral = new_peer_key
        
        # Деривація нового вхідного ланцюга
        shared = _compute_ecdh_secret(self._state.my_ephemeral, new_peer_key)
        self._state.master_secret, self._state.inbound_chain = _evolve_master_secret(
            self._state.master_secret, shared
        )
        
        # Генеруємо нову пару ключів та деривуємо вихідний ланцюг
        self._state.my_ephemeral = _create_ephemeral_keypair()
        shared = _compute_ecdh_secret(self._state.my_ephemeral, new_peer_key)
        self._state.master_secret, self._state.outbound_chain = _evolve_master_secret(
            self._state.master_secret, shared
        )
    
    def _cache_skipped_keys(self, from_seq: int, to_seq: int):
        """Зберегти ключі для пропущених повідомлень"""
        if to_seq - from_seq > self._state.MAX_CACHED_KEYS:
            raise RuntimeError("Занадто багато пропущених повідомлень")
        
        if not self._state.inbound_chain:
            return
        
        key_bytes = _pubkey_to_bytes(self._state.peer_ephemeral)
        key_fingerprint = base64.b64encode(key_bytes[:32]).decode()
        
        seq = from_seq
        while seq < to_seq:
            self._state.inbound_chain, msg_key = _advance_chain(self._state.inbound_chain)
            self._state.missed_msg_keys[(key_fingerprint, seq)] = msg_key
            seq += 1
            
            # Очищаємо старі ключі якщо забагато
            while len(self._state.missed_msg_keys) > self._state.MAX_CACHED_KEYS:
                oldest = next(iter(self._state.missed_msg_keys))
                del self._state.missed_msg_keys[oldest]
        
        self._state.msgs_received = to_seq


# Аліаси для сумісності з існуючим кодом
DoubleRatchet = ForwardSecureChannel
RatchetState = SecureSessionState


# Методи-аліаси для сумісності
ForwardSecureChannel.init_as_alice = ForwardSecureChannel.setup_as_initiator
ForwardSecureChannel.init_as_bob = ForwardSecureChannel.setup_as_responder
ForwardSecureChannel.ratchet_encrypt = ForwardSecureChannel.encrypt_message
ForwardSecureChannel.ratchet_decrypt = ForwardSecureChannel.decrypt_message
