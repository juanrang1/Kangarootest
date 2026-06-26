# Guía: Recuperar clave privada con Kangaroo (pubkey + ECDLP)

Guía paso a paso para recuperar una clave privada de Ethereum/secp256k1 cuando
faltan caracteres **contiguos** (p.ej. los últimos N hex) y la dirección **hizo
transacciones de salida** (por lo que su clave pública está expuesta on-chain).

**Cuándo sirve este método:**
- Faltan caracteres **contiguos** de la clave (un bloque seguido, no salteados).
- La dirección **envió** al menos una transacción (revela la pubkey).
- Hasta ~22-24 hex faltantes con varias GPUs. Más allá no es viable.

**Por qué funciona:** con la pubkey, el problema es un logaritmo discreto en un
intervalo. Kangaroo lo resuelve en ~√n en vez de n. 15 hex (60 bits) pasan de
2^60 (décadas por fuerza bruta) a ~2^30 operaciones (minutos).

---

## AVISO DE SEGURIDAD (leer primero)

La clave recuperada aparece en una **GPU alquilada con root del proveedor**.
Asume que queda **comprometida** en el momento en que se muestra.

- **NO** importes ni uses la clave dentro del pod.
- En cuanto la tengas: desde **tu propia máquina** (teléfono/PC de confianza),
  importa la clave, crea una **wallet NUEVA**, y mueve **todos los fondos** ahí.
- Considera la clave recuperada como quemada después de vaciarla.

---

## NOTA SOBRE EL PEGADO EN MÓVIL (importante)

Al pegar código en `nano` desde el móvil, a veces se **comen los asteriscos `*`**
(rompe todas las multiplicaciones). Para evitarlo, aplica los parches con el
**truco del heredoc** (`python3 - << 'EOF' ... EOF`): el contenido va literal y
no se mangle. Todos los parches de abajo usan ese método.

---

# PARTE 1 — Extraer la clave pública de una transacción

## 1.1 Subir el script

Sube `extraer_pubkey.py` al pod (ya trae secp256k1 + keccak propios y el
arreglo del User-Agent; sin dependencias, solo Python estándar).

## 1.2 Configurar

Edita la sección CONFIG al inicio del archivo (`nano extraer_pubkey.py`):

```python
RPC_URL = "https://ethereum-rpc.publicnode.com"   # ver lista de RPCs abajo
TX_HASH = "0x...."                                 # hash de tx de SALIDA (66 chars)
CLAVE_PARCIAL = "...."   # 64 hex, con los faltantes en cualquier valor (p.ej. ceros)
HEX_FALTANTES = 15       # cuántos hex finales faltan
```

Reglas:
- `TX_HASH` debe ser una transacción donde **tu dirección fue el remitente (from)**.
  Solo las de salida llevan tu firma y revelan la pubkey.
- `TX_HASH` debe tener exactamente **66 caracteres** (`0x` + 64 hex).
  Verifica con: `echo -n "0xTUHASH" | wc -c`  -> debe dar 66.
- `CLAVE_PARCIAL` debe tener exactamente **64 hex**. Pon los faltantes como ceros.

## 1.3 Correr

```bash
python3 extraer_pubkey.py
```

Salida esperada:
```
Auto-test del nucleo cripto... OK
Consultando la transaccion 0x... ...
Remitente (from): 0x....
--- Resultado ---
Direccion derivada de la pubkey: 0x....
OK  coincide con 'from'  ->  la pubkey es CORRECTA.
Clave publica (comprimida):   02....
Clave publica (sin comprimir): 04....
--- Rango para Kangaroo ---
inicio: ....
fin:    ....
Archivo 'kangaroo_in.txt' escrito (start / stop / pubkey).
```

Si dice **"OK coincide con 'from'"** -> la pubkey es correcta y ya tienes
`kangaroo_in.txt` listo. Si dice **"NO coincide"** -> esa tx no sirve, prueba
con otra transacción de salida.

## 1.4 Si el RPC falla

- **Error 403 Forbidden:** ya está resuelto en el script (manda User-Agent de
  navegador). Si usas una versión vieja, parchéala:
  ```bash
  python3 - << 'EOF'
  s=open('extraer_pubkey.py').read()
  old='headers={"Content-Type":"application/json"})'
  new='headers={"Content-Type":"application/json","User-Agent":"Mozilla/5.0"})'
  s=s.replace(old,new); open('extraer_pubkey.py','w').write(s)
  print("parcheado" if "User-Agent" in s else "no encontrado")
  EOF
  ```
- **Connection refused / timeout:** ese RPC no es alcanzable desde el pod.
  Cambia `RPC_URL` por otro de esta lista (uno a la vez):
  ```
  https://ethereum-rpc.publicnode.com
  https://rpc.ankr.com/eth
  https://eth.drpc.org
  https://api.securerpc.com/v1
  https://eth.llamarpc.com
  ```

---

# PARTE 2 — Instalar y compilar Kangaroo

Kangaroo (JeanLucPons) es de 2020 y no compila de fábrica en CUDA 13 + GPUs
Blackwell (RTX 5090, `sm_120`). Estos pasos arreglan todos los errores.

## 2.1 Clonar

```bash
cd /workspace
git clone https://github.com/JeanLucPons/Kangaroo
cd Kangaroo
```

## 2.2 Ver tu entorno (referencia)

```bash
nvcc --version          # versión de CUDA (esta guía probada con 13.0)
ls -d /usr/local/cuda*  # ruta de CUDA (normalmente /usr/local/cuda)
```

## 2.3 Arreglo 1 — `#include <cstdint>` faltante

**Error:** `'uint32_t' has not been declared ... did you forget '#include <cstdint>'?`
**Causa:** g++ moderno es estricto; el código no incluye `<cstdint>`.
**Fix (parcha todos los archivos de una vez):**

```bash
python3 - << 'EOF'
import glob
for f in glob.glob("*.h") + glob.glob("*.cpp") + glob.glob("SECPK1/*.h") + glob.glob("SECPK1/*.cpp") + glob.glob("GPU/*.h"):
    s = open(f, encoding="utf-8", errors="ignore").read()
    if "cstdint" not in s and "stdint.h" not in s:
        open(f, "w").write("#include <cstdint>\n" + s)
        print("parchado:", f)
print("listo")
EOF
```

## 2.4 Arreglo 2 — `cudaDeviceProp` sin `computeMode`

**Error:** `class "cudaDeviceProp" has no member "computeMode"` (GPUEngine.cu:371)
**Causa:** CUDA 13 eliminó el campo `computeMode` (deprecado hace años).
**Fix (reemplaza el acceso por 0; NO comentar líneas, eso rompe el array):**

```bash
git checkout -- GPU/GPUEngine.cu   # por si quedó tocado de un intento previo
python3 - << 'EOF'
f="GPU/GPUEngine.cu"
s=open(f,encoding="utf-8",errors="ignore").read()
s=s.replace("deviceProp.computeMode","0")
open(f,"w").write(s)
print("arreglado:", "deviceProp.computeMode" not in s)
EOF
```

## 2.5 Compilar (para RTX 5090 = `sm_120` = `ccap=120`)

```bash
mkdir -p obj/GPU obj/SECPK1
make gpu=1 ccap=120 CUDA=/usr/local/cuda CXXCUDA=/usr/bin/g++ all
```

- Para otra GPU, cambia `ccap`: 4090 -> `89`, 3090 -> `86`, A100 -> `80`.
- Compilación exitosa termina con una línea `... -o kangaroo` y crea el binario.

Verifica:
```bash
ls -la kangaroo
```

Si sale **otro** error de compilación distinto a los dos de arriba, suele ser
otro header faltante (mismo fix que 2.3) o algo de CUDA 13 en `GPU/*.cu`.
Si se complica, existen forks de Kangaroo ya actualizados para GPUs nuevas.

---

# PARTE 3 — Probar que funciona (clave de juguete)

Antes del rango real, confirma que compiló y corre con una clave conocida en un
rango chico. Sube `kangaroo_prueba.py` y córrelo:

```bash
python3 kangaroo_prueba.py     # escribe prueba_in.txt (clave k0 = 1234ABCD5678)
./kangaroo -gpu prueba_in.txt
```

Debe encontrar `Priv: 0x1234ABCD5678` en segundos/minutos. Si lo hace, todo
el sistema está validado de punta a punta.

> Nota: si sale `Warning, items lost`, es por la config de puntos distinguidos;
> en el rango real se ajusta con `-d` (ver abajo). No afecta la validez.

---

# PARTE 4 — Búsqueda real

## 4.1 Llevar el archivo a la carpeta de Kangaroo

`kangaroo_in.txt` lo creó `extraer_pubkey.py` en `/workspace` (no en
`/workspace/Kangaroo`). Cópialo a donde está el binario:

```bash
cp /workspace/kangaroo_in.txt .
wc -l kangaroo_in.txt    # debe dar 3 (inicio / fin / pubkey)
```

## 4.2 Lanzar

```bash
./kangaroo -gpu -d 22 kangaroo_in.txt
```

- `-gpu`: usa la GPU.
- `-d 22`: grado de puntos distinguidos. Para ~60 bits, 20-25 va bien.
  Si ves muchos "items lost", **sube** el `-d`. Si tarda en arrancar, bájalo.

**Qué muestra:** una línea de estado que se actualiza (velocidad `MK/s`,
`Count 2^xx`, `Dead`). **No muestra ETA.** El tiempo total solo sale al final:
```
Key# 0 [..]Pub: 0x....
        Priv: 0x<TU CLAVE PRIVADA COMPLETA>
Done: Total time 00:04:00
```

## 4.3 Estimar el tiempo

Kangaroo es ~√(rango). Tiempo ≈ 2^(bits/2) / velocidad.

| Faltan | Bits | Operaciones | 1x 5090 | 8x 5090 |
|---|---|---|---|---|
| 15 | 60 | 2^30 | ~minutos | segundos |
| 18 | 72 | 2^36 | ~horas | ~30 min |
| 20 | 80 | 2^40 | ~días | ~horas |
| 22 | 88 | 2^44 | ~semanas | ~días |

Si el `Count` pasa de ~2^(bits/2 + 2) sin encontrar nada, probablemente la
clave **no está en el rango**: revisa que la parte conocida sea exacta y que
los caracteres faltantes sean realmente los del bloque que indicaste.

---

# PARTE 5 — Multi-GPU (opcional, para rangos grandes)

Kangaroo reparte solo entre las GPUs visibles con `-gpu` y `-gpuId`. Para varias
tarjetas en un pod, indica los IDs separados por coma:

```bash
./kangaroo -gpu -gpuId 0,1,2,3,4,5,6,7 -d 23 kangaroo_in.txt
```

Todas atacan el mismo rango colaborando; el tiempo baja casi linealmente con el
número de GPUs. Sube un poco el `-d` (p.ej. 23-24) cuando uses muchas GPUs.

---

# RESUMEN RÁPIDO (chuleta)

```bash
# 1. Pubkey + rango
nano extraer_pubkey.py          # poner RPC_URL, TX_HASH, CLAVE_PARCIAL, HEX_FALTANTES
python3 extraer_pubkey.py       # -> kangaroo_in.txt  (debe decir "OK coincide")

# 2. Kangaroo
cd /workspace && git clone https://github.com/JeanLucPons/Kangaroo && cd Kangaroo
# fix cstdint:
python3 - << 'EOF'
import glob
for f in glob.glob("*.h")+glob.glob("*.cpp")+glob.glob("SECPK1/*.h")+glob.glob("SECPK1/*.cpp")+glob.glob("GPU/*.h"):
    s=open(f,encoding="utf-8",errors="ignore").read()
    if "cstdint" not in s and "stdint.h" not in s:
        open(f,"w").write("#include <cstdint>\n"+s)
EOF
# fix computeMode:
python3 - << 'EOF'
f="GPU/GPUEngine.cu"; s=open(f,encoding="utf-8",errors="ignore").read()
open(f,"w").write(s.replace("deviceProp.computeMode","0"))
EOF
# compilar (5090 = ccap 120):
mkdir -p obj/GPU obj/SECPK1
make gpu=1 ccap=120 CUDA=/usr/local/cuda CXXCUDA=/usr/bin/g++ all

# 3. Búsqueda real
cp /workspace/kangaroo_in.txt .
./kangaroo -gpu -d 22 kangaroo_in.txt

# 4. SEGURIDAD: mover fondos a wallet nueva DESDE TU MÁQUINA, no el pod.
```
```
