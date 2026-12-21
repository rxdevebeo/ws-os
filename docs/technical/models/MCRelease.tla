----------------------------- MODULE MCRelease -----------------------------
(* Значения для проверки: четыре выпуска — прежний, с исправлением (эпоха *)
(* выше), с миграцией и ключом запаски, неподписанный.                    *)
EXTENDS Release

MCReleases == {"old", "fixed", "spare", "unsigned"}
MCKeyOf == [r \in MCReleases |->
    CASE r = "unsigned" -> "none" [] r = "spare" -> "spare" [] OTHER -> "work"]
MCEpochOf == [r \in MCReleases |-> IF r = "old" THEN 0 ELSE 1]
MCFormatOf == [r \in MCReleases |-> IF r = "spare" THEN 1 ELSE 0]
=============================================================================
