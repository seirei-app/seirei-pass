----------------------------- MODULE MergeOrder -----------------------------
(***************************************************************************)
(* Checks the merge rules alone.  Each initial state is one small version  *)
(* graph.  The model then processes its versions in every order, also with *)
(* parents after children, and may process each version again at any time. *)
(***************************************************************************)
EXTENDS Merge

CONSTANTS
  Size,        \* Number of versions in the graph
  Items,       \* Item ids
  Counters,    \* Timestamp counters.  Two versions can have the same one.
  WithMissing  \* Whether a version can name a parent that nobody has

VARIABLES
  graph,  \* The versions.  Parents come from lower positions.
  view    \* The merged state of the client

vars == <<graph, view>>

\* Two devices write the versions, and the higher device_id writes first, so
\* the order of the ids is not the order of the graph.
Id(n) == <<2 - ((n - 1) % 2), n>>
MissingId == <<9, 9>>

Versions(n) ==
  [id : {Id(n)},
   item : IF n = 1 THEN {CHOOSE i \in Items : TRUE} ELSE Items,
   stamp : {<<0, c>> : c \in Counters},
   parents : SUBSET ({Id(m) : m \in 1..(n - 1)}
                     \union (IF WithMissing THEN {MissingId} ELSE {})),
   body : {"content", "deleted"}]

RECURSIVE Graphs(_)
Graphs(n) ==
  IF n = 0 THEN {<<>>}
  ELSE {Append(g, v) : g \in Graphs(n - 1), v \in Versions(n)}

Init == graph \in Graphs(Size) /\ view = EmptyView

\* The bound matters only when M1 is removed.  Otherwise the second
\* processing of a version changes nothing.
Process(n) ==
  /\ Len(view.applied) <= Size
  /\ view' = MergeVersion(view, graph[n])
  /\ UNCHANGED graph

Next == \E n \in 1..Size : Process(n)

Spec == Init /\ [][Next]_vars

----------------------------------------------------------------------------

PositionOf(id) == CHOOSE i \in DOMAIN view.applied : view.applied[i] = id

IsApplied(v) == v.id \in Range(view.applied)

ParentsFirst ==
  \A n \in 1..Size : \A m \in 1..(n - 1) :
    graph[m].id \in graph[n].parents
      => PositionOf(graph[m].id) < PositionOf(graph[n].id)

TypeOK ==
  /\ Range(view.applied) \subseteq {graph[n].id : n \in 1..Size}
  /\ view.current \subseteq Range(graph)

\* INV-5.  The graph order is one order with parents first.  Every other one
\* must give the same current and displayed versions.
OrderIndependence ==
  (Range(view.applied) = {graph[n].id : n \in 1..Size} /\ ParentsFirst)
    => LET reference == MergeAll(EmptyView, graph).current
       IN /\ view.current = reference
          /\ \A i \in ItemsIn(reference) :
               Shown(view.current, i) = Shown(reference, i)

\* INV-6.  The second part says that a client never skips a version for good:
\* it can still process each version that it has not processed yet.
NoSilentLoss ==
  /\ \A n \in 1..Size : IsApplied(graph[n]) =>
       \/ graph[n] \in view.current
       \/ \E m \in 1..Size :
            /\ IsApplied(graph[m])
            /\ PositionOf(graph[n].id) < PositionOf(graph[m].id)
            /\ graph[n].item = graph[m].item
            /\ graph[n].id \in graph[m].parents
  /\ \A n \in 1..Size : ~IsApplied(graph[n]) => ENABLED (Process(n) /\ view' # view)

\* INV-7
DeletionNeverHidesEdit ==
  \A v \in view.current : HasContent(v) => HasContent(Shown(view.current, v.item))

\* INV-11, for the merge itself: no change_id is processed twice.
NoDoubledChange ==
  \A i, j \in DOMAIN view.applied :
    view.applied[i] = view.applied[j] => i = j

\* The clock of a device never goes back, and a new version is always after
\* everything that its device knew, except at the maximum value.
ClockMovesForward ==
  LET Clocks == (0..2) \X (0..1)
  IN \A clock \in Clocks, now \in 0..2 :
       LET next == Tick(clock, now, 2, 1)
       IN /\ next \in Clocks
          /\ next[1] >= now
          /\ After(next, clock) \/ (clock = <<2, 1>> /\ next = clock)
          /\ \A other \in Clocks :
               ~After(clock, Latest(clock, other)) /\ ~After(other, Latest(clock, other))

=============================================================================
