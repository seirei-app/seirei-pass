------------------------------- MODULE Merge -------------------------------
(***************************************************************************)
(* The merge rules M1 to M5 and the hybrid logical clock of                *)
(* docs/specs/sync-protocol.md, as pure operators.  MergeOrder checks them *)
(* alone, and Sync uses the same operators inside the protocol.            *)
(*                                                                         *)
(* A version is a record with at least these fields:                       *)
(*   id       <<device, n>>, the change_id.  Its first part stands for the *)
(*            device_id that M3 compares.                                  *)
(*   item     the item_id                                                  *)
(*   stamp    <<wall, counter>>                                            *)
(*   parents  set of ids                                                   *)
(*   body     "deleted", or anything else for content                      *)
(*                                                                         *)
(* A view is what one client has merged:                                   *)
(*   applied  the ids that it processed, in order                          *)
(*   current  the versions that no later version replaced                  *)
(***************************************************************************)
EXTENDS Integers, Sequences, FiniteSets

CONSTANT Broken  \* The one rule that this run removes, or "none".

Rule(name) == Broken # name

Range(s) == {s[i] : i \in DOMAIN s}

----------------------------------------------------------------------------
(* Timestamps *)

After(a, b) == a[1] > b[1] \/ (a[1] = b[1] /\ a[2] > b[2])

Latest(a, b) == IF After(a, b) THEN a ELSE b

\* The clock value of a local edit, when the device clock shows `now`.
Tick(clock, now, maxWall, maxCounter) ==
  IF now > clock[1] THEN <<now, 0>>
  ELSE IF clock[2] < maxCounter THEN <<clock[1], clock[2] + 1>>
  ELSE IF clock[1] < maxWall THEN <<clock[1] + 1, 0>>
  ELSE clock

----------------------------------------------------------------------------
(* Merge *)

EmptyView == [applied |-> <<>>, current |-> {}]

HasContent(v) == v.body # "deleted"

\* The order of M3: timestamp, then device_id, then change_id.
Above(v, w) ==
  \/ After(v.stamp, w.stamp)
  \/ v.stamp = w.stamp /\ After(v.id, w.id)

Greatest(versions) ==
  CHOOSE v \in versions : \A w \in versions : w = v \/ Above(v, w)

\* M2: which current versions the new version v replaces.
Replaced(view, v) ==
  {c \in view.current :
     IF Rule("replace-only-parents")
     THEN /\ c.id \in v.parents
          /\ Rule("ignore-parents-of-other-items") => c.item = v.item
     ELSE c.item = v.item}

\* M1 and M2.
MergeVersion(view, v) ==
  LET known == v.id \in Range(view.applied)
      orphan == ~(v.parents \subseteq Range(view.applied))
  IN IF \/ Rule("skip-known-changes") /\ known
        \/ ~Rule("keep-orphans") /\ orphan
     THEN view
     ELSE [applied |-> Append(view.applied, v.id),
           current |-> (view.current \ Replaced(view, v)) \union {v}]

RECURSIVE MergeAll(_, _)
MergeAll(view, versions) ==
  IF versions = <<>> THEN view
  ELSE MergeAll(MergeVersion(view, Head(versions)), Tail(versions))

\* M3 and M4: the version that the client displays for an item that has at
\* least one current version.  The item is deleted if that version is.
Shown(current, item) ==
  LET all == {v \in current : v.item = item}
      content == {v \in all : HasContent(v)}
  IN Greatest(IF Rule("edit-beats-deletion") /\ content # {}
              THEN content ELSE all)

ItemsIn(current) == {v.item : v \in current}

=============================================================================
