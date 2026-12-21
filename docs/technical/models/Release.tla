------------------------------ MODULE Release ------------------------------
(* Выпуски на двух слотах: запись, проба, подтверждение, откат, отзыв ключа *)
(* и сбой питания между любыми двумя записями на диск. Проверяет замысел, а *)
(* не код: соответствие действий функциям — docs/models/README.md, при      *)
(* правке выпусков меняются обе стороны. Запуск — tools/test-models.sh.     *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Releases,        \* имена выпусков
    KeyOf,           \* выпуск -> "work" | "spare" | "none" (подписи нет)
    EpochOf,         \* выпуск -> release_epoch
    FormatOf,        \* выпуск -> data_format
    MaxBoots,        \* MAX_TRIAL_BOOTS
    EpochNeedsHeader \* TRUE — эпоха пишется, только если заголовок записан

Slots == {1, 2}
None == 0
Empty == "empty"     \* в заголовке: слот пуст
Garbage == "garbage" \* на диске: недописанный или испорченный контейнер
Image == "image"

VARIABLES
    \* Диск выпусков: заголовок пишется одним сектором — целиком или никак.
    active, trial, boots, slot, revoked,
    data,            \* что на самом деле лежит в слотах
    \* Том /data.
    vEpoch, vFormat, vRevoked,
    \* Память: пропадает при сбое питания.
    mode,            \* "off" | "boot" | "up" | "epoch" (между заголовком и томом)
    run,             \* None или номер слота
    runTrial, running, \* проба ли это; имя выпуска или Image
    programs,        \* программы запущены
    writing,         \* слот, который пишет release set, или None
    toVolume,        \* отзыв записан в заголовок, но ещё не на том
    \* История для свойств.
    healthy,         \* выпуски, прошедшие пробу
    tried,           \* загрузок подряд с идущей пробы
    broken           \* запущено то, что запускать нельзя

disk == <<active, trial, boots, slot, revoked, data>>
volume == <<vEpoch, vFormat, vRevoked>>
ram == <<mode, run, runTrial, running, programs, writing, toVolume>>
history == <<healthy, tried, broken>>
vars == <<disk, volume, ram, history>>

Max(a, b) == IF a > b THEN a ELSE b
Other(s) == 3 - s
Target == IF active = 1 THEN 2 ELSE 1
Trusted(r) == KeyOf[r] # "none" /\ KeyOf[r] \notin revoked
AboveFloors(r) == EpochOf[r] >= vEpoch /\ FormatOf[r] >= vFormat

Init ==
    /\ active = None /\ trial = None /\ boots = 0
    /\ slot = [s \in Slots |-> Empty] /\ data = [s \in Slots |-> Garbage]
    /\ revoked = {} /\ vRevoked = {} /\ vEpoch = 0 /\ vFormat = 0
    /\ mode = "off" /\ run = None /\ runTrial = FALSE /\ running = Image
    /\ programs = FALSE /\ writing = None /\ toVolume = FALSE
    /\ healthy = {} /\ tried = 0 /\ broken = FALSE

PowerCut ==
    /\ mode' = "off" /\ run' = None /\ runTrial' = FALSE /\ running' = Image
    /\ programs' = FALSE /\ writing' = None /\ toVolume' = FALSE
    /\ UNCHANGED <<disk, volume, history>>

(* Header::choose и запись заголовка до чтения слота. *)
ChooseTrial ==
    /\ mode = "off" /\ trial # None /\ boots < MaxBoots /\ slot[trial] # Empty
    /\ boots' = boots + 1 /\ tried' = tried + 1
    /\ mode' = "boot" /\ run' = trial /\ runTrial' = TRUE
    /\ UNCHANGED <<active, trial, slot, revoked, data, volume, running,
                   programs, writing, toVolume, healthy, broken>>

ChooseActive ==
    /\ mode = "off" /\ ~(trial # None /\ boots < MaxBoots /\ slot[trial] # Empty)
    /\ trial' = None /\ boots' = 0 /\ tried' = 0
    /\ mode' = "boot" /\ runTrial' = FALSE
    /\ run' = IF active # None /\ slot[active] # Empty THEN active ELSE None
    /\ UNCHANGED <<active, slot, revoked, data, volume, running, programs,
                   writing, toVolume, healthy, broken>>

(* Подпись, ключ и SHA-256 заголовка сошлись. *)
Loads(s) == data[s] # Garbage /\ data[s] = slot[s] /\ Trusted(data[s])

(* release::load не прошёл: Header::fail, выбор заново. *)
LoadFails ==
    /\ mode = "boot" /\ (IF run = None THEN FALSE ELSE ~Loads(run))
    /\ trial' = IF trial = run THEN None ELSE trial
    /\ boots' = IF trial = run THEN 0 ELSE boots
    /\ active' = IF active = run THEN None ELSE active
    /\ slot' = [slot EXCEPT ![run] = Empty]
    /\ mode' = "off" /\ run' = None /\ runTrial' = FALSE /\ tried' = 0
    /\ UNCHANGED <<revoked, data, volume, running, programs, writing,
                   toVolume, healthy, broken>>

(* Ядро работает, консоль доступна. Программы — если выпуск не ниже границ *)
(* тома и ключ не отозван на томе (format_refusal, revoked_refusal).       *)
Up ==
    /\ mode = "boot" /\ (IF run = None THEN TRUE ELSE Loads(run))
    /\ LET r == IF run = None THEN Image ELSE data[run]
           ok == IF run = None THEN vEpoch = 0 /\ vFormat = 0
                 ELSE AboveFloors(r) /\ KeyOf[r] \notin vRevoked
       IN /\ running' = r /\ programs' = ok
          /\ broken' = (broken \/ (ok /\ run # None /\
                (KeyOf[r] = "none" \/ KeyOf[r] \in revoked \cup vRevoked
                 \/ EpochOf[r] < vEpoch \/ FormatOf[r] < vFormat)))
    /\ mode' = "up"
    /\ UNCHANGED <<disk, volume, run, runTrial, writing, toVolume, healthy, tried>>

(* Миграция (задание before) поднимает data_format до подтверждения. *)
Migrate ==
    /\ mode = "up" /\ programs /\ run # None
    /\ vFormat' = Max(vFormat, FormatOf[running])
    /\ UNCHANGED <<disk, vEpoch, vRevoked, ram, history>>

(* release::confirm: сначала заголовок, потом эпоха на томе. *)
Confirm ==
    /\ mode = "up" /\ programs /\ runTrial /\ trial = run /\ writing = None
    /\ slot[run] = running
    /\ active' = run /\ trial' = None /\ boots' = 0 /\ tried' = 0
    /\ runTrial' = FALSE /\ mode' = "epoch"
    /\ healthy' = healthy \cup {running}
    /\ UNCHANGED <<slot, revoked, data, volume, run, running, programs,
                   writing, toVolume, broken>>

(* Заголовок не записался: проба остаётся пробой. *)
ConfirmWriteFails ==
    /\ mode = "up" /\ programs /\ runTrial /\ trial = run /\ writing = None
    /\ IF EpochNeedsHeader THEN UNCHANGED volume
       ELSE /\ vEpoch' = Max(vEpoch, EpochOf[running])
            /\ UNCHANGED <<vFormat, vRevoked>>
    /\ UNCHANGED <<disk, ram, history>>

(* apps::record_format: и после подтверждения, и у действующего выпуска *)
(* после загрузки (сбой между заголовком и томом догоняется здесь).     *)
RecordEpoch ==
    /\ programs /\ run # None /\ ~runTrial /\ active = run
    /\ mode \in {"up", "epoch"}
    /\ vEpoch' = Max(vEpoch, EpochOf[running])
    /\ vFormat' = Max(vFormat, FormatOf[running])
    /\ mode' = "up"
    /\ UNCHANGED <<disk, vRevoked, run, runTrial, running, programs, writing,
                   toVolume, history>>

Console == mode = "up"

(* release set: слот освобождается в заголовке до первой записи данных. *)
SetBegin ==
    /\ Console /\ writing = None /\ ~(run = Target /\ runTrial)
    /\ writing' = Target
    /\ slot' = [slot EXCEPT ![Target] = Empty]
    /\ data' = [data EXCEPT ![Target] = Garbage]
    /\ trial' = IF trial = Target THEN None ELSE trial
    /\ boots' = IF trial = Target THEN 0 ELSE boots
    /\ tried' = IF trial = Target THEN 0 ELSE tried
    \* Работающий выпуск — в памяти, слот под ним можно переписать.
    /\ UNCHANGED <<active, revoked, volume, mode, run, runTrial, running,
                   programs, toVolume, healthy, broken>>

SetEnd(r) ==
    /\ Console /\ writing # None
    /\ Trusted(r) /\ KeyOf[r] \notin vRevoked /\ AboveFloors(r)
    /\ data' = [data EXCEPT ![writing] = r]
    /\ slot' = [slot EXCEPT ![writing] = r]
    /\ trial' = writing /\ boots' = 0 /\ tried' = 0 /\ writing' = None
    /\ UNCHANGED <<active, revoked, volume, mode, run, runTrial, running,
                   programs, toVolume, healthy, broken>>

SetAborted ==
    /\ Console /\ writing # None /\ writing' = None
    /\ UNCHANGED <<disk, volume, mode, run, runTrial, running, programs,
                   toVolume, history>>

Cancel ==
    /\ Console /\ trial # None
    /\ trial' = None /\ boots' = 0 /\ tried' = 0 /\ runTrial' = FALSE
    /\ UNCHANGED <<active, slot, revoked, data, volume, mode, run, running,
                   programs, writing, toVolume, healthy, broken>>

(* release rollback без идущей пробы: прежний выпуск пробуется заново. *)
Rollback ==
    /\ Console /\ trial = None /\ active # None /\ slot[Target] # Empty
    /\ AboveFloors(slot[Target])
    /\ trial' = Target /\ boots' = 0 /\ tried' = 0
    /\ UNCHANGED <<active, slot, revoked, data, volume, mode, run, runTrial,
                   running, programs, writing, toVolume, healthy, broken>>

(* release key revoke: заголовок, затем копия на томе. *)
Revoke ==
    /\ Console /\ "work" \notin revoked
    /\ revoked' = revoked \cup {"work"}
    /\ LET drop == trial # None /\ slot[trial] # Empty /\ KeyOf[slot[trial]] = "work"
       IN /\ trial' = IF drop THEN None ELSE trial
          /\ boots' = IF drop THEN 0 ELSE boots
          /\ tried' = IF drop THEN 0 ELSE tried
          /\ runTrial' = IF drop THEN FALSE ELSE runTrial
    /\ toVolume' = TRUE
    /\ UNCHANGED <<active, slot, data, volume, mode, run, running, programs,
                   writing, healthy, broken>>

RevokeToVolume ==
    /\ toVolume /\ toVolume' = FALSE
    /\ vRevoked' = vRevoked \cup revoked
    /\ UNCHANGED <<disk, vEpoch, vFormat, mode, run, runTrial, running,
                   programs, writing, history>>

(* Контейнер в слоте испортился (диск или чужая запись мимо ядра). *)
Corrupt(s) ==
    /\ data[s] # Garbage /\ data' = [data EXCEPT ![s] = Garbage]
    /\ UNCHANGED <<active, trial, boots, slot, revoked, volume, ram, history>>

Next ==
    \/ PowerCut \/ ChooseTrial \/ ChooseActive \/ LoadFails \/ Up
    \/ Migrate \/ Confirm \/ ConfirmWriteFails \/ RecordEpoch
    \/ SetBegin \/ SetAborted \/ Cancel \/ Rollback \/ Revoke \/ RevokeToVolume
    \/ \E r \in Releases : SetEnd(r)
    \/ \E s \in Slots : Corrupt(s)

\* Загрузка не останавливается на полпути сама.
Spec == Init /\ [][Next]_vars
        /\ WF_vars(ChooseTrial) /\ WF_vars(ChooseActive)
        /\ WF_vars(LoadFails) /\ WF_vars(Up)

----------------------------------------------------------------------------
(* Не запускается неподписанное, отозванное и то, что ниже границ тома. *)
OnlyAllowed == ~broken

(* Действующим становится только выпуск, проработавший пробу. *)
ActiveIsHealthy == active # None => slot[active] \in healthy

(* Подтверждение не отрезает дорогу назад: эпоха тома не выше эпохи *)
(* действующего выпуска.                                            *)
ActiveNotCutOff ==
    active # None => EpochOf[slot[active]] >= vEpoch

(* Проба не повторяется без конца. *)
TrialIsBounded == tried <= MaxBoots /\ boots <= MaxBoots

(* Пока слот пишется, он не действует и не пробуется. *)
WrittenSlotIsIdle == writing # None => active # writing /\ trial # writing

(* Границы на томе только растут, отзыв не забывается. *)
FloorsOnlyGrow ==
    [][vEpoch' >= vEpoch /\ vFormat' >= vFormat
       /\ revoked \subseteq revoked' /\ vRevoked \subseteq vRevoked']_vars

(* Когда сбои питания кончились, машина доходит до ядра с консолью. *)
AlwaysBoots ==
    <>[][~PowerCut]_vars =>
        ((mode = "off") ~> (mode \in {"up", "epoch"}))
=============================================================================
