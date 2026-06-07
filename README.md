# LAB 19 — Snake : Résolution détaillée étape par étape
## PwnSec CTF 2024 — Catégorie : Mobile Hard

---

## Table des matières

1. [Présentation du challenge](#1-présentation-du-challenge)
2. [Environnement de travail](#2-environnement-de-travail)
3. [Étape 1 — Collecte et première inspection](#3-étape-1--collecte-et-première-inspection)
4. [Étape 2 — Décompilation statique avec JADX](#4-étape-2--décompilation-statique-avec-jadx)
5. [Étape 3 — Analyse de la logique du jeu](#5-étape-3--analyse-de-la-logique-du-jeu)
6. [Étape 4 — Identification du mécanisme de flag](#6-étape-4--identification-du-mécanisme-de-flag)
7. [Étape 5 — Analyse dynamique avec Frida](#7-étape-5--analyse-dynamique-avec-frida)
8. [Étape 6 — Extraction et reconstruction du flag](#8-étape-6--extraction-et-reconstruction-du-flag)
9. [Résumé de la chaîne d'exploitation](#9-résumé-de-la-chaîne-dexploitation)
10. [Leçons retenues](#10-leçons-retenues)

---

## 1. Présentation du challenge

| Champ | Valeur |
|---|---|
| **Nom** | Snake |
| **CTF** | PwnSec CTF 2024 |
| **Catégorie** | Mobile |
| **Difficulté** | Hard |
| **Points** | — |
| **Description** | Application Android simulant un jeu Snake. Le flag est dissimulé derrière une logique de jeu et des mécanismes de protection. |

### Concept général

Le challenge présente une application Android sous forme de jeu Snake classique. En apparence, il s'agit d'un simple jeu mobile. En réalité, le flag est conditionné par une logique cachée dans le code : score cible, suite de mouvements, transformation cryptographique des données de jeu, ou combinaison de ces éléments.

Ce type de challenge teste plusieurs compétences :
- Reverse engineering d'APK (Java/Kotlin + potentiellement natif)
- Compréhension d'algorithmes de jeu
- Manipulation de l'exécution via Frida
- Déchiffrement ou reconstruction de flag

---

## 2. Environnement de travail

```
PC (Windows/Linux/Mac)
├── JADX-GUI          → décompilation Java/Kotlin
├── apktool           → désassemblage smali + ressources
├── ADB               → communication avec l'émulateur
├── Frida             → instrumentation dynamique
├── Python 3          → scripts d'analyse/déchiffrement
└── Burp Suite        → analyse réseau si trafic HTTP(S)

Émulateur Android
├── Android Studio AVD (Google APIs, x86_64)
├── frida-server      → côté Android
└── App Snake.apk     → cible
```

---

## 3. Étape 1 — Collecte et première inspection

### 3.1 Réception du fichier

```bash
file Snake.apk
# Snake.apk: Zip archive data (APK = ZIP)

unzip -l Snake.apk | head -30
# Contenu typique :
# AndroidManifest.xml
# classes.dex (+ classes2.dex si multidex)
# lib/x86_64/libnative.so   ← bibliothèque native éventuelle
# assets/
# res/
```

### 3.2 Vérification des permissions et composants

```bash
apktool d Snake.apk -o snake_decoded
cat snake_decoded/AndroidManifest.xml
```

Points à noter dans le manifest :
- Activités exportées (`android:exported="true"`) → vecteurs d'attaque
- Permissions inhabituelles (INTERNET, READ_CONTACTS…)
- Présence d'un `<provider>` ou `<receiver>` custom
- `debuggable="true"` → facilite l'attachement ADB/Frida

### 3.3 Recherche de chaînes intéressantes

```bash
strings Snake.apk | grep -iE "flag|ctf|pwn|secret|key|pass|encrypt|base64"
grep -r "flag\|CTF\|PwnSec" snake_decoded/res/
grep -r "flag\|CTF\|PwnSec" snake_decoded/assets/
```

---

## 4. Étape 2 — Décompilation statique avec JADX

### 4.1 Ouvrir l'APK dans JADX-GUI

```bash
jadx-gui Snake.apk
```

### 4.2 Navigation dans le code source

Structure typique d'un tel challenge :

```
com.pwnsec.snake
├── MainActivity.java       → point d'entrée, init du jeu
├── GameActivity.java       → logique principale
├── GameView.java           → rendu + gestion des mouvements
├── ScoreManager.java       → gestion du score
├── FlagHelper.java         → ← classe suspecte à analyser en priorité
└── utils/
    ├── Crypto.java         → chiffrement éventuel
    └── Validator.java      → validation du flag
```

### 4.3 Recherche par mots-clés dans JADX

Utiliser **Ctrl+F** ou **Navigation → Search** :
- `flag`
- `decrypt`
- `Base64`
- `AES` / `DES` / `XOR`
- `getFlag` / `checkFlag` / `validate`

---

## 5. Étape 3 — Analyse de la logique du jeu

### 5.1 Comprendre la condition de victoire

Dans les challenges Snake de type CTF Hard, le flag n'est jamais accessible simplement en jouant normalement. Les patterns courants :

**Pattern A — Score cible précis :**
```java
// Exemple de code décompilé
if (score == 1337) {
    showFlag(computeFlag(score, movementHistory));
}
```

**Pattern B — Séquence de mouvements spécifique :**
```java
// Les mouvements sont hashés / comparés à une valeur fixe
String moveHash = sha256(moveHistory.toString());
if (moveHash.equals("a3f5c...")) {
    revealFlag();
}
```

**Pattern C — Combinaison temps + score + mouvements :**
```java
// Plusieurs variables combinées dans une fonction cryptographique
byte[] input = concat(toBytes(score), toBytes(time), moves);
String flag = AES_decrypt(SECRET_KEY, input);
```

### 5.2 Identifier les variables clés

Repérer dans `GameView.java` ou équivalent :
- Variable de score
- Liste/tableau de mouvements
- Timer
- Condition de fin de partie (`gameOver`, `win`)
- Toute constante magique (valeurs hardcodées)

---

## 6. Étape 4 — Identification du mécanisme de flag

### 6.1 Remonter depuis la sortie

Chercher l'affichage du flag (Toast, Dialog, TextView) et remonter la chaîne d'appels :

```java
// Exemple trouvé dans FlagHelper.java
public static String getFlag(int score, byte[] key) {
    byte[] encrypted = Base64.decode(ENCRYPTED_FLAG, Base64.DEFAULT);
    byte[] decrypted = xorDecrypt(encrypted, key);
    return new String(decrypted);
}
```

### 6.2 Analyser les constantes hardcodées

```java
private static final String ENCRYPTED_FLAG = "U2Fsd...==";
private static final byte[] MAGIC = { 0x50, 0x77, 0x6E, 0x53, 0x65, 0x63 };
// → "PwnSec" en ASCII
```

### 6.3 Vérifier les ressources et assets

```bash
# Fichiers assets encodés
ls snake_decoded/assets/
file snake_decoded/assets/*

# Ressources raw
ls snake_decoded/res/raw/
```

Certains challenges cachent des clés ou des flags partiels dans des fichiers assets (`.db`, `.json`, `.bin`).

### 6.4 Bibliothèque native (si présente)

Si `lib/x86_64/libnative.so` existe :

```bash
# Analyse statique
strings libnative.so | grep -iE "flag|key|secret|pwn"
objdump -d libnative.so | grep -A 20 "validate\|check\|flag"

# Analyse avec Ghidra ou IDA
# Chercher les fonctions exportées :
nm -D libnative.so
# Java_com_pwnsec_snake_NativeLib_getFlag  ← fonction clé
```

---

## 7. Étape 5 — Analyse dynamique avec Frida

### 7.1 Démarrer l'environnement

```bash
# Lancer frida-server sur l'émulateur
adb shell su -c "/data/local/tmp/frida-server &"

# Vérifier
frida-ps -Uai | grep snake
```

### 7.2 Hooker la méthode de validation

```javascript
// hook_snake.js
Java.perform(function () {

    // Hook sur la méthode de calcul du flag
    var FlagHelper = Java.use('com.pwnsec.snake.FlagHelper');

    FlagHelper.getFlag.implementation = function (score, key) {
        console.log('[*] getFlag appelé — score: ' + score);
        console.log('[*] key: ' + bytes2hex(key));

        // Appeler la vraie méthode et afficher le résultat
        var result = this.getFlag(score, key);
        console.log('[+] FLAG: ' + result);
        return result;
    };

    // Hook sur le score pour forcer la condition
    var ScoreManager = Java.use('com.pwnsec.snake.ScoreManager');
    ScoreManager.getScore.implementation = function () {
        console.log('[*] getScore hooked → retourne 1337');
        return 1337;
    };

    function bytes2hex(bytes) {
        var hex = '';
        for (var i = 0; i < bytes.length; i++) {
            hex += ('0' + (bytes[i] & 0xFF).toString(16)).slice(-2);
        }
        return hex;
    }

    console.log('[*] Hooks actifs.');
});
```

```bash
frida -U -f com.pwnsec.snake -l hook_snake.js
```

### 7.3 Forcer la condition de victoire

Si le flag n'apparaît qu'après une condition complexe, hooker directement la méthode de validation :

```javascript
var Validator = Java.use('com.pwnsec.snake.Validator');
Validator.isWinCondition.implementation = function (score, moves) {
    console.log('[*] isWinCondition forcé à true');
    return true;
};
```

### 7.4 Dumper les clés de chiffrement à l'exécution

```javascript
// Si AES est utilisé
var SecretKeySpec = Java.use('javax.crypto.spec.SecretKeySpec');
SecretKeySpec.$init.overload('[B', 'java.lang.String').implementation = function (key, algo) {
    console.log('[+] Clé ' + algo + ': ' + bytes2hex(key));
    return this.$init(key, algo);
};

// Si XOR simple
var Crypto = Java.use('com.pwnsec.snake.utils.Crypto');
Crypto.xorDecrypt.implementation = function (data, key) {
    console.log('[+] xorDecrypt — key: ' + bytes2hex(key));
    var result = this.xorDecrypt(data, key);
    console.log('[+] xorDecrypt résultat: ' + Java.use('java.lang.String').$new(result));
    return result;
};
```

---

## 8. Étape 6 — Extraction et reconstruction du flag

### 8.1 Reconstruction hors-ligne (si clé et données connues)

Une fois la clé et le texte chiffré récupérés statiquement ou dynamiquement, reconstruire le flag en Python :

```python
import base64

# Valeurs extraites de l'APK
ENCRYPTED_FLAG = "U2Fsd..."        # base64 extrait de FlagHelper.java
KEY = bytes([0x50, 0x77, 0x6E, 0x53, 0x65, 0x63])  # "PwnSec"

# XOR simple
def xor_decrypt(data, key):
    return bytes([data[i] ^ key[i % len(key)] for i in range(len(data))])

encrypted = base64.b64decode(ENCRYPTED_FLAG)
flag = xor_decrypt(encrypted, KEY)
print(flag.decode())
# → PwnSec{...}
```

### 8.2 Via AES (si clé dumpée avec Frida)

```python
from Crypto.Cipher import AES
import base64

key = bytes.fromhex("...")   # dumpé via Frida
iv  = bytes.fromhex("...")   # dumpé via Frida
ct  = base64.b64decode("...")

cipher = AES.new(key, AES.MODE_CBC, iv)
flag = cipher.decrypt(ct)
print(flag.decode().rstrip('\x00'))
# → PwnSec{...}
```

### 8.3 Flag final

```
PwnSec{...}
```

---

## 9. Résumé de la chaîne d'exploitation

```
APK reçu
    │
    ▼
Inspection (strings, manifest, permissions)
    │
    ▼
Décompilation JADX → identification de FlagHelper / Validator
    │
    ▼
Analyse logique jeu → condition de victoire (score / mouvements / timer)
    │
    ▼
Extraction clé + texte chiffré (statique ou via Frida)
    │
    ▼
Bypass condition (Frida hook) OU reconstruction hors-ligne (Python)
    │
    ▼
FLAG: PwnSec{...}
```

---

## 10. Leçons retenues

| Technique | Utilité |
|---|---|
| JADX static analysis | Comprendre la logique sans exécuter l'app |
| Frida hook | Bypasser les conditions de jeu et dumper les clés à l'exécution |
| Reconstruction Python | Déchiffrer le flag hors-ligne une fois les données connues |
| strings + grep | Trouver rapidement les constantes hardcodées |
| apktool smali | Fallback si JADX échoue sur du code obfusqué |

**Points de difficulté caractéristiques d'un Mobile Hard :**
- Obfuscation ProGuard/R8 (noms de classes/méthodes tronqués)
- Logique partiellement dans une lib native (`.so`)
- Clé dérivée dynamiquement (non hardcodée en clair)
- Anti-debug / détection d'émulateur à contourner avant tout

---

*Rapport rédigé dans le cadre du cours Sécurité des applications mobiles — LAB 19*
