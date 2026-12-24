-- Minimal test module for .olean M4 decoder layout verification
axiom myP : Prop
axiom myQ : Prop
axiom myp1 : myP

def myId.{u} (A : Sort u) (x : A) : A := x
theorem myThm : myP -> myP := fun h => h

def myLetId.{u} (A : Sort u) (x : A) : A :=
  let y := x
  y

def myNatLit : Nat := 42
def myStrLit : String := "hello"
