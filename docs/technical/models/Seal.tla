-------------------------------- MODULE Seal --------------------------------
(* Ключ хранилища, запечатанный в TPM под ядро (docs/SEALING.md): на томе    *)
(* лежит по одной копии на каждое ядро, которому можно его открыть. Порядок  *)
(* записей — чтобы ни сбой питания, ни откат не оставили работающее ядро без *)
(* ключа, а отменённое ядро его потеряло. Код — kernel/src/vaultkey.rs.      *)
EXTENDS Naturals

CONSTANTS
    Kernels,    \* ядра выпусков
    MaxBoots,   \* MAX_TRIAL_BOOTS
    MaxImages,  \* сколько раз образ переустанавливают
    SealFirst   \* TRUE — копия для нового ядра пишется до заголовка выпусков

Image == "image"
None == "none"

VARIABLES
    active, trial, boots,   \* заголовок диска выпусков: один сектор
    image,                  \* номер образа: от него PCR 4 и 9
    sealed,                 \* копии на томе: <<образ, ядро>>
    mode, running, key,     \* "off" | "up"; ядро; открыт ли ключ
    doing                   \* начатая запись выпуска: ядро или None

vars == <<active, trial, boots, image, sealed, mode, running, key, doing>>

Here(ks) == {image} \X ks
Needed == {Image, active} \cup (IF trial = None THEN {} ELSE {trial})

Init ==
    /\ active = Image /\ trial = None /\ boots = 0 /\ image = 0
    /\ sealed = {<<0, Image>>}
    /\ mode = "off" /\ running = Image /\ key = FALSE /\ doing = None

PowerCut ==
    /\ mode' = "off" /\ running' = Image /\ key' = FALSE /\ doing' = None
    /\ UNCHANGED <<active, trial, boots, image, sealed>>

Start(k) ==
    /\ mode' = "up" /\ running' = k /\ key' = (<<image, k>> \in sealed)
    /\ UNCHANGED <<image, sealed, doing>>

BootTrial ==
    /\ mode = "off" /\ trial # None /\ boots < MaxBoots
    /\ boots' = boots + 1 /\ UNCHANGED <<active, trial>> /\ Start(trial)

BootActive ==
    /\ mode = "off" /\ (trial = None \/ boots >= MaxBoots)
    /\ trial' = None /\ boots' = 0 /\ UNCHANGED active /\ Start(active)

(* Ядро выпуска трижды не дошло до тома: тот же выпуск с ядром образа. *)
BootImage ==
    /\ mode = "off" /\ (trial = None \/ boots >= MaxBoots)
    /\ trial' = None /\ boots' = 0 /\ UNCHANGED active /\ Start(Image)

(* release set, release rollback: копия для нового ядра и заголовок. Вместе *)
(* с ней — все недостающие: после запасного ключа копий может не быть ни    *)
(* одной, и сбой питания оставил бы без ключа действующее ядро.             *)
SealNew(k) ==
    /\ SealFirst /\ mode = "up" /\ key /\ doing = None
    /\ sealed' = sealed \cup Here(Needed \cup {k}) /\ doing' = k
    /\ UNCHANGED <<active, trial, boots, image, mode, running, key>>

SetTrial ==
    /\ SealFirst /\ mode = "up" /\ doing # None
    /\ trial' = doing /\ boots' = 0 /\ doing' = None
    /\ UNCHANGED <<active, image, sealed, mode, running, key>>

(* Выпуск не дописан или заголовок не записался: копия лишняя. *)
SetFails ==
    /\ SealFirst /\ mode = "up" /\ doing # None /\ doing' = None
    /\ UNCHANGED <<active, trial, boots, image, sealed, mode, running, key>>

(* Обратный порядок: модель должна его отвергнуть. *)
SetTrialEarly(k) ==
    /\ ~SealFirst /\ mode = "up" /\ key /\ doing = None
    /\ trial' = k /\ boots' = 0 /\ doing' = k
    /\ UNCHANGED <<active, image, sealed, mode, running, key>>

SealLate ==
    /\ ~SealFirst /\ mode = "up" /\ doing # None
    /\ sealed' = sealed \cup Here({doing}) /\ doing' = None
    /\ UNCHANGED <<active, trial, boots, image, mode, running, key>>

Confirm ==
    /\ mode = "up" /\ trial # None /\ running = trial /\ doing = None
    /\ active' = trial /\ trial' = None /\ boots' = 0
    /\ UNCHANGED <<image, sealed, mode, running, key, doing>>

Cancel ==
    /\ mode = "up" /\ trial # None /\ doing = None
    /\ trial' = None /\ boots' = 0
    /\ UNCHANGED <<active, image, sealed, mode, running, key, doing>>

(* Лишние копии стираются только после заголовка: и сразу, и при загрузке. *)
(* Здесь же пишутся недостающие — после запасного ключа.                   *)
Tidy ==
    /\ mode = "up" /\ key /\ doing = None /\ sealed # Here(Needed)
    /\ sealed' = Here(Needed)
    /\ UNCHANGED <<active, trial, boots, image, mode, running, key, doing>>

(* Образ переустановлен или сменили его секреты: PCR другие. Диск выпусков *)
(* и том целы.                                                             *)
NewImage ==
    /\ mode = "off" /\ image < MaxImages /\ image' = image + 1
    /\ UNCHANGED <<active, trial, boots, sealed, mode, running, key, doing>>

(* Владелец вводит запасной ключ с консоли. *)
Recover ==
    /\ mode = "up" /\ ~key /\ key' = TRUE
    /\ UNCHANGED <<active, trial, boots, image, sealed, mode, running, doing>>

Next ==
    \/ PowerCut \/ BootTrial \/ BootActive \/ BootImage \/ SetTrial
    \/ SetFails \/ SealLate \/ Confirm \/ Cancel \/ Tidy \/ NewImage \/ Recover
    \/ \E k \in Kernels \cup {Image} : SealNew(k) \/ SetTrialEarly(k)

Spec == Init /\ [][Next]_vars /\ WF_vars(Tidy) /\ WF_vars(SetTrial \/ SetFails)

----------------------------------------------------------------------------
(* Пока образ тот же, что запечатывал, ключ открывается любому ядру,       *)
(* которое машина может запустить: и пробе, и действующему, и ядру образа. *)
KnownImage == \E k \in Kernels \cup {Image} : <<image, k>> \in sealed
NeverLocked == (mode = "up" /\ KnownImage) => key

(* Отменённому и прежнему ядру ключ не остаётся, если машина работает. *)
OldLoseKey ==
    <>[][~PowerCut /\ ~Cancel /\ ~Confirm /\ ~NewImage
         /\ ~(\E k \in Kernels \cup {Image} : SealNew(k))]_vars =>
        []((mode = "up" /\ key) ~> (mode = "off" \/ sealed = Here(Needed)))
=============================================================================
