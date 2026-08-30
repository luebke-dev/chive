"""A small, deliberately naive ed25519 reference.

It exists only as a yardstick for the fast implementation and for generating
constants. It is not constant time and is not meant for production use."""
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493

def inv(x): return pow(x, P - 2, P)

D  = -121665 * inv(121666) % P
D2 = 2 * D % P
I  = pow(2, (P - 1) // 4, P)          # sqrt(-1)

def xrecover(y):
    xx = (y * y - 1) * inv(D * y * y + 1) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = x * I % P
    if x % 2 != 0:
        x = P - x
    return x

BY = 4 * inv(5) % P
BX = xrecover(BY) % P
B  = (BX, BY)

def edwards_add(A, Bp):
    x1, y1 = A; x2, y2 = Bp
    k = D * x1 * x2 * y1 * y2 % P
    x3 = (x1 * y2 + x2 * y1) * inv(1 + k) % P
    y3 = (y1 * y2 + x1 * x2) * inv(1 - k) % P
    return (x3, y3)

def scalarmult(Pt, e):
    Q = (0, 1)
    for bit in bin(e)[2:]:
        Q = edwards_add(Q, Q)
        if bit == '1':
            Q = edwards_add(Q, Pt)
    return Q

def encode(Pt):
    x, y = Pt
    return (y | ((x & 1) << 255)).to_bytes(32, "little")

def on_curve(Pt):
    x, y = Pt
    return (-x * x + y * y - 1 - D * x * x * y * y) % P == 0
