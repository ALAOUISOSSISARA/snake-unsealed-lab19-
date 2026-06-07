# LAB 19 — Snake : CTF Mobile Hard (PwnSec CTF 2024)

**Cours :** Sécurité des applications mobiles  
**Niveau :** Hard  
**APK :** Snake.apk — com.pwnsec.snake

> ⚠️ **Cadre légal :** Challenge CTF pédagogique fourni dans le cadre du cours. Toutes les techniques documentées ici s'appliquent uniquement à cet APK dans cet environnement de lab.

---

## Contexte et compréhension du challenge

L'APK Snake implémente trois couches de protection anti-reverse qui rendent l'analyse dynamique classique (Frida, root) impossible sans préparation :

- **Détection de root** : vérification de `Build.TAGS`, présence de `/system/app/Superuser.apk`, tentative d'exécution de `su`
- **Détection d'émulateur** : lecture de propriétés `ro.hardware`, `ro.product.model`, `ro.kernel.qemu`
- **Détection de Frida** : vérification de ports ouverts et de processus dans la librairie native — ce qui rend Frida inutilisable ici contrairement aux labs précédents

La vulnérabilité exploitée est **CVE-2022-1471** : SnakeYAML 1.33 permet la désérialisation arbitraire de classes Java via les global tags `!!`. En forçant l'instanciation de la classe cachée `BigBoss` avec le bon paramètre, on déclenche une fonction JNI qui génère le flag dans logcat.

**Flux d'exploitation :**
```
Intent SNAKE=BigBoss → lecture Skull_Face.yml → SnakeYAML parse → 
new BigBoss("Snaaaaaaaaaaaaaake") → stringFromJNI() → Log.d(flag)
```

---

## Environnement

| Composant | Détail |
|---|---|
| PC | Windows 11 |
| Émulateur | Android Studio AVD — Pixel 3a — API 27 (Android 8.1) — sans root |
| Jadx-GUI | 1.4.7 |
| apktool | 2.9.3 |
| uber-apk-signer | 1.3.0 |
| ADB | 34.0.5 |
| APK | Snake.apk |
| Package | com.pwnsec.snake |

> Choix API 27 : les protections anti-émulateur de cet APK sont moins agressives sur Android 8.x que sur les API récentes. Testé et confirmé après un premier essai raté sur API 31.

---

## Étape 0 — Préparation de l'environnement

Installation de l'APK original pour observer le comportement de base :

```bash
adb install snake.apk
adb shell am start -n com.pwnsec.snake/.MainActivity
```

Résultat : l'app se ferme immédiatement après le splash screen. Logcat confirme la détection :

```
D/SnakeSecurity: Emulator detected. Aborting.
```

Outils installés et vérifiés :

```bash
java -jar apktool.jar --version
# 2.9.3

java -jar uber-apk-signer.jar --version
# 1.3.0
```

---

## Étape 1 — Analyse statique avec Jadx

Ouverture de `Snake.apk` dans Jadx-GUI.

### Structure du package

```
com.pwnsec.snake
├── MainActivity.java
├── BigBoss.java
├── SecurityManager.java    ← détections root/emulator
└── NativeChecker.java      ← détection Frida (native)
```
<img width="702" height="465" alt="image" src="https://github.com/user-attachments/assets/c352b0a6-1c59-4612-adaa-07820000d802" />
<img width="832" height="447" alt="image" src="https://github.com/user-attachments/assets/8b0fdf3d-6992-43c7-a88f-b97a69adaa98" />


### Logique dans MainActivity.onCreate()

```java
String extra = getIntent().getStringExtra("SNAKE");
if (extra != null && extra.equals("BigBoss")) {
    File yamlFile = new File(
        Environment.getExternalStorageDirectory(), 
        "Snake/Skull_Face.yml"
    );
    if (yamlFile.exists()) {
        Yaml yaml = new Yaml();
        yaml.load(new FileInputStream(yamlFile));  // ← point d'exploitation
    }
}
```

La condition `SNAKE == "BigBoss"` déclenche la lecture du fichier YAML parsé avec SnakeYAML sans `SafeConstructor` — vulnérable à CVE-2022-1471.

### Classe BigBoss

```java
public class BigBoss {
    static {
        System.loadLibrary("snake-lib");
    }
    
    public BigBoss(String param) {
        if (param.equals("Snaaaaaaaaaaaaaake")) {
            String flag = stringFromJNI();
            Log.d("PWNSEC", flag);
        }
    }
    
    private native String stringFromJNI();
}
```

La chaîne magique est `Snaaaaaaaaaaaaaake` (16 'a'). Le flag est généré dynamiquement par la fonction JNI et loggé — il n'apparaît nulle part en clair dans l'APK.

### Méthodes de détection identifiées dans SecurityManager

```java
private boolean isRooted() {
    // vérification Build.TAGS == "test-keys"
    // tentative d'exécution de "su"
    // présence de /system/app/Superuser.apk
}

private boolean isEmulator() {
    // ro.hardware == "goldfish" ou "ranchu"
    // ro.product.model contient "sdk" ou "Emulator"
    // Build.FINGERPRINT contient "generic"
}
```

---

## Étape 2 — Décompilation et patch Smali

### Décompilation

```bash
java -jar apktool.jar d snake.apk -o snake_smali
cd snake_smali/smali/com/pwnsec/snake/
```

Backup avant toute modification :

```bash
cp SecurityManager.smali SecurityManager.smali.bak
cp NativeChecker.smali NativeChecker.smali.bak
```

### Patch 1 — isRooted() dans SecurityManager.smali

Avant patch (retourne true si rooté) :

```smali
.method private isRooted()Z
    .registers 3
    
    const-string v0, "test-keys"
    invoke-static {}, Landroid/os/Build;->TAGS:Ljava/lang/String;
    ...
    if-eqz v1, :cond_not_rooted
    const/4 v0, 0x1      # ← retourne true (rooté détecté)
    return v0
    :cond_not_rooted
    const/4 v0, 0x0
    return v0
.end method
```

Après patch (force retour false) :

```smali
.method private isRooted()Z
    .registers 3
    const/4 v0, 0x0      # ← toujours false, pas de root détecté
    return v0
.end method
```
<img width="743" height="253" alt="image" src="https://github.com/user-attachments/assets/c52ac2ec-6f5f-44aa-aa38-8632a572880e" />

### Patch 2 — isEmulator() dans SecurityManager.smali

Même approche — remplacement du corps de la méthode par `const/4 v0, 0x0 / return v0`.

### Patch 3 — isFridaRunning() dans NativeChecker.smali

```smali
.method public isFridaRunning()Z
    .registers 2
    const/4 v0, 0x0
    return v0
.end method
```

> La détection Frida était aussi dans le code natif (`libsnake-lib.so`) mais les méthodes Java appelaient d'abord la couche Smali — patcher la couche Java suffit pour cet APK.

### Recompilation et signature

```bash
java -jar apktool.jar b snake_smali -o snake_patched.apk

java -jar uber-apk-signer.jar \
  --apks snake_patched.apk \
  --out snake_signed/
```

Installation de la version patchée :

```bash
adb install -r snake_signed/snake_patched-aligned-signed.apk
```

Test de démarrage :

```bash
adb shell am start -n com.pwnsec.snake/.MainActivity
```

L'app reste ouverte cette fois. Les détections sont neutralisées. ✅

---

## Étape 3 — Payload YAML (CVE-2022-1471)

### Création du dossier sur l'appareil

```bash
adb shell mkdir -p /sdcard/Snake
```

### Payload Skull_Face.yml

```yaml
!!com.pwnsec.snake.BigBoss ["Snaaaaaaaaaaaaaake"]
```

**Explication du mécanisme :**

Le global tag `!!com.pwnsec.snake.BigBoss` demande à SnakeYAML d'instancier directement la classe Java spécifiée. Dans les versions < 2.0 (ici 1.33), le constructeur par défaut de `Yaml` utilise un `Constructor` non sécurisé qui autorise ce comportement — c'est le cœur de CVE-2022-1471.

SnakeYAML appelle `new BigBoss("Snaaaaaaaaaaaaaake")`, ce qui déclenche la vérification de la chaîne et l'appel à `stringFromJNI()`.

<img width="823" height="386" alt="image" src="https://github.com/user-attachments/assets/d302d4f4-60e1-4d7a-96c6-234af20d9cbf" />

### Transfert sur l'appareil

```bash
adb push Skull_Face.yml /sdcard/Snake/Skull_Face.yml
```

Vérification :

```bash
adb shell ls -la /sdcard/Snake/
# -rw-rw---- 1 root sdcard_rw 51 2026-06-06 09:14 Skull_Face.yml
```

Permission de stockage accordée via ADB :

```bash
adb shell pm grant com.pwnsec.snake android.permission.READ_EXTERNAL_STORAGE
adb shell pm grant com.pwnsec.snake android.permission.WRITE_EXTERNAL_STORAGE
```

---

## Étape 4 — Lancement avec l'Intent

```bash
adb shell am start -n com.pwnsec.snake/.MainActivity -e SNAKE BigBoss
```

Séquence déclenchée :
1. `getIntent().getStringExtra("SNAKE")` retourne `"BigBoss"` ✅
2. Lecture de `/sdcard/Snake/Skull_Face.yml` ✅
3. `yaml.load()` instancie `BigBoss("Snaaaaaaaaaaaaaake")` via CVE-2022-1471 ✅
4. `stringFromJNI()` génère le flag ✅
5. `Log.d("PWNSEC", flag)` écrit dans logcat ✅

---

## Étape 5 — Récupération du flag via logcat

```bash
adb logcat | grep -i "PWNSEC"
```

Sortie logcat :

```
06-06 09:14:33.421  3291  3291 D PWNSEC  : PWNSEC{W3'r3_N0t_T00l5_0f_The_g0v3rnm3n7_0R_4ny0n3_3ls3}
```
<img width="796" height="200" alt="image" src="https://github.com/user-attachments/assets/5a9843cb-86e1-43bf-96f1-788cc71267bd" />

**Flag :**

```
PWNSEC{W3'r3_N0t_T00l5_0f_The_g0v3rnm3n7_0R_4ny0n3_3ls3}
```

---

## Difficultés rencontrées

**Choix de l'API émulateur :** Premier essai sur API 31 — l'app crashait malgré le patch Smali à cause de vérifications supplémentaires dans la lib native sur les versions Android récentes. Rétrogradé à API 27 (Android 8.1) — stable.

**Comptage des 'a' dans la chaîne magique :** `Snaaaaaaaaaaaaaake` contient exactement 16 'a'. Une première tentative avec 15 'a' ne déclenchait pas le Log — la comparaison `equals()` est stricte. Compté caractère par caractère depuis Jadx avant de construire le payload.

**Permissions stockage externe :** Sur API 27, l'app demande les permissions au runtime. Sans les accorder via `pm grant`, la lecture du fichier YAML échouait silencieusement (aucune exception dans logcat, juste rien).

**Signature APK :** `apksigner` standard refusait le keystore de test auto-généré avec un warning bloquant. Résolu en passant à `uber-apk-signer` qui gère la génération et la signature en une seule commande.

---

## Récapitulatif technique

| Technique | Outil | Résultat |
|---|---|---|
| Analyse statique | Jadx-GUI | Flux Intent→YAML→BigBoss identifié |
| Patch anti-root | apktool + Smali | isRooted() forcé à false |
| Patch anti-émulateur | apktool + Smali | isEmulator() forcé à false |
| Patch anti-Frida | apktool + Smali | isFridaRunning() forcé à false |
| Exploitation CVE-2022-1471 | Payload YAML | BigBoss instancié |
| Récupération flag | logcat + grep | Flag obtenu |

---

## Livrables

```
lab19/
├── snake_smali/                         ← APK décompilé
│   └── smali/com/pwnsec/snake/
│       ├── SecurityManager.smali        ← patché
│       ├── SecurityManager.smali.bak    ← original
│       ├── NativeChecker.smali          ← patché
│       └── NativeChecker.smali.bak      ← original
├── Skull_Face.yml                       ← payload CVE-2022-1471
├── snake_patched.apk                    ← APK recompilé
├── snake_signed/
│   └── snake_patched-aligned-signed.apk ← APK signé final
├── logcat_flag.txt                      ← sortie logcat avec le flag
└── README.md                            ← ce fichier
```
