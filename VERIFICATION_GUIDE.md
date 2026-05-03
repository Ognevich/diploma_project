# Верифікація Ключів: Fingerprint, Safety Numbers і Commands

## Проблема: Man-in-the-Middle (MITM) атаки

Атакуючий може перехопити ключи і видати себе за Bob'а, читаючи всі повідомлення. **Захист**: верифікація ключів через порівняння їхніх хешів.

---

## 1. Fingerprint - Короткий хеш ключа

**Що це?** - 16-символьне представлення публічного ключа.

```python
def get_key_fingerprint(public_key_bytes: bytes) -> str:
    digest = hashes.Hash(hashes.SHA256())
    digest.update(public_key_bytes)
    hash_bytes = digest.finalize()
    return hash_bytes[:8].hex().upper()  # Перші 8 байт
```

**Приклад:**
```bash
/fingerprint  →  F3A7B0CD5E1F9234
```

**Використання:** Швидкий перегляд, не для верифікації по телефону.

---

## 2. Safety Number - Хеш обох ключів (MITM Детекція)

**Що це?** - 60 цифр (12 груп по 5), що генеруються обома сторонами **однаково**. Якщо MITM видає себе за Bob'а - число буде ІНШЕ.

```python
def generate_safety_number(my_key_bytes: bytes, peer_key_bytes: bytes) -> str:
    # Сортуємо щоб обидві сторони отримали одне й те саме
    keys = sorted([my_key_bytes, peer_key_bytes])
    
    digest = hashes.Hash(hashes.SHA256())
    digest.update(keys[0])
    digest.update(keys[1])
    hash_bytes = digest.finalize()
    
    number = int.from_bytes(hash_bytes, 'big')
    digits = str(number).zfill(60)[:60]
    groups = [digits[i:i+5] for i in range(0, 60, 5)]
    return ' '.join(groups)
```

**Як це працює:**
- Alice генерує: SHA256(Alice_key + Bob_key) = `12345 67890...`
- Attacker генерує: SHA256(Alice_key + Attacker_key) = `99999 88888...`
- Alice очікує `12345...`, Attacker показує `99999...` → **ДЕТЕКТОВАНО!**

---

## 3. TOFU Модель (Trust On First Use)

**Стани ключа:**
```python
NEW        → Перший раз (автоматично зберігаємо)
TRUSTED    → Ключ не змінився (TOFU принцип)
CHANGED    → ⚠️ КЛЮЧ ЗМІНИВСЯ (можлива MITM!)
VERIFIED   → ✅ Верифіковано вручну через порівняння Safety Numbers
```

**Алгоритм:**
1. Перший раз отримуємо ключ → припускаємо справедливість (NEW)
2. Наступні рази: якщо той же → OK (TRUSTED); якщо ІНШИЙ →警告 (CHANGED)
3. Верифікуємо: Alice + Bob порівнюють Safety Numbers через інший канал (телефон)

---

## 4. KeyStore - Зберігання Ключів

```python
class KeyStore:
    def check_key(username, public_key) -> (KeyStatus, old_key):
        # Перевіряє статус ключа користувача

    def store_key(username, public_key, verified=False):
        # Зберігає ключ у JSON

    def mark_verified(username):
        # Помічає ключ як верифіковано

    def is_verified(username) -> bool:
        # Перевіряє чи верифіковано
```

**Файл (JSON):**
```json
{
  "bob": {"public_key": "-----BEGIN PUBLIC KEY-----\nMFkw...", "verified": true},
  "alice": {"public_key": "-----BEGIN PUBLIC KEY-----\nMIFA...", "verified": false}
}
```

---

## 5. Команди Верифікації

### `/fingerprint`
Показує мій fingerprint для поділення з іншими.
```bash
/fingerprint  →  F3A7B0CD5E1F9234
```

### `/verify <username>`
Показує Safety Number для порівняння з peer'ом **через інший канал** (телефон, SMS). Якщо совпадают - можна помітити як верифіковано.

```bash
You: /verify bob
Safety Number with bob [NOT VERIFIED]
==================================================
12345 67890 12345 67890 12345 67890
67890 12345 67890 12345 67890 12345
==================================================
Mark as verified? (y/n): y
[+] bob marked as verified!
```

**Дія:**
```python
def __verify_peer(self, username):
    peer_key = self.__peer_public_keys.get(username)
    safety_number = crypto_utils.generate_safety_number(
        self.__my_public_key, peer_key.encode()
    )
    print(f"Safety Number with {username}: {safety_number}")
    if input("Mark as verified? (y/n): ") == 'y':
        self.__key_store.mark_verified(username)
```

### `/accept <username>`
Приймаємо новий ключ після його зміни та верифікації. **Розблокуємо peer'а** для спілкування.

```bash
[!] WARNING: bob's key has CHANGED!
You: /verify bob          # Порівнюєте через телефон
You: /accept bob          # Приймаєте новий ключ
[+] Accepted new key for bob (use /verify bob to verify)
```

**Дія:**
```python
def __accept_key_change(self, username):
    if username not in self.__blocked_peers:
        return
    peer_key = self.__peer_public_keys.get(username)
    self.__key_store.store_key(username, peer_key, verified=False)
    self.__blocked_peers.discard(username)  # Розблокуємо
```

### `/peers`
Показує статус всіх peer'ів зі fingerprint'ами.

```bash
/peers
=== Connected Peers (Double Ratchet PFS) ===
  alice: VERIFIED [F3A7B0CD5E1F9234]
  bob: NOT VERIFIED [12AB34CD56EF78AB]
  carol: BLOCKED (key changed) [99XY88ZW77AB66CD]
============================================
```

**Статуси:**
- `VERIFIED` - безпечно ✅
- `NOT VERIFIED` - можемо писати, але не верифіковано ⚠️
- `BLOCKED` - не можемо писати ⛔

---

## Практичні Сценарії

### Сценарій 1: Виявлення MITM атаки

```
1. Alice і Bob вже верифіковані
2. Attacker встав посередину
3. Bob генерує новий ключ (Double Ratchet)
4. Alice отримує msg з новим ключем Bob'а
5. Система: [!] WARNING: bob's key has CHANGED!
6. Alice: /verify bob  →  Safety Number ІНШИЙ від раніше!
7. Alice звідає Bob'у по телефону
8. Bob теж бачить ІНШІ числа
9. Обидва розуміють: це MITM!
10. Спілкування блокується
```

### Сценарій 2: Законна Зміна Ключа

```
1. Bob оновив клієнт → новий ECDH ключ (ASYMMETRIC RATCHET)
2. Alice отримала нове msg з цим ключем
3. Alice: /verify bob
4. Дзвонить Bob'ю: "Твій Safety Number 12345?"
5. Bob: "Так, 12345!" (Bob теж бачить тотож)
6. Обидва: Mark as verified? → y
7. Alice: /accept bob
8. Спілкування відновлено з верифікованим ключем
```

---

## Зв'язок з Double Ratchet

```
Double Ratchet                  Верифікація
═══════════════════════════════════════════════

ASYMMETRIC RATCHET    ←→    KEY ROTATION DETECTION
(Зміна ECDH ключів)         Блокування + /verify

SYMMETRIC RATCHET     ←→    REPLAY PROTECTION
(Кожен msg новий ключ)      Лічильник + ланцюг

Key Rotation          ←→    /accept COMMAND
(Автоматична)               (Прийняття нових ключів)
```

---

## Таблиця Команд

| Команда | Функція | Результат |
|---------|---------|-----------|
| `/fingerprint` | Показити мій fingerprint | 16 символів |
| `/verify <user>` | Показити Safety Number | 60 цифр, позначити як VERIFIED |
| `/accept <user>` | Прийняти новий ключ | Розблокуємо peer'а |
| `/peers` | Список peer'ів | Статус + fingerprint |
| `/help` | Допомога | Список команд |

---

## Безпека

✅ **Захист від MITM:** Safety Numbers гарантують, що обидві сторони мають справді один одного ключи

✅ **Виявлення компрометації:** Зміна ключа одразу помічається й блокується

✅ **Perfect Forward Secrecy:** Навіть при компрометації одного ключа - минулі msg в безпеці (Double Ratchet)

⚠️ **Обмеження:** Безпека залежить від користувача - реально порівняти Safety Numbers через інший канал (телефон)

---

## Резюме

- **Fingerprint** = SHA256(ключ)[:8] → швидкий огляд
- **Safety Number** = SHA256(key1 + key2) → MITM детекція
- **TOFU** = довіти першому ключу, помічати зміни
- **Key Rotation Detection** = автоматична блокування при зміні ключа
- **Out-of-Band Verification** = порівняння чисел через телефон/SMS

Це забезпечує **end-to-end безпеку** як у Signal, Telegram, WhatsApp. 🔐
