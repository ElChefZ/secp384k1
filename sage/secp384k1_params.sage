"""Prime order of finite field underlying secp384k1 (2^384 - 25454517)"""
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE7B984B

"""Finite field underlying secp384k1"""
F = FiniteField(P)

"""Elliptic curve secp384k1: y^2 = x^3 + 10"""
C = EllipticCurve([F(0), F(10)])

"""Base point of secp384k1 (SHA384('secp384k1 generator:2'), even y)"""
G = C.lift_x(0xA7B1E206F9D3D7F8A4F19DE3DE57A6692A6877201701C7AF742DE371BCBBA9C4E77634F3FF4AD0C4A2BA9C395C21B3B7)
if int(G[1]) & 1:
    # G.y is even
    G = -G

"""Prime order of secp384k1"""
N = C.order()

"""Finite field of scalars of secp384k1"""
Z = FiniteField(N)

""" Beta value of secp384k1 non-trivial endomorphism: lambda * (x, y) = (beta * x, y)"""
BETA = F(5)^((P-1)/3)

""" Lambda value of secp384k1 non-trivial endomorphism: lambda * (x, y) = (beta * x, y)"""
LAMBDA = Z(7)^((N-1)/3)

assert is_prime(P)
assert is_prime(N)

assert BETA != F(1)
assert BETA^3 == F(1)
assert BETA^2 + BETA + 1 == 0

assert LAMBDA != Z(1)
assert LAMBDA^3 == Z(1)
assert LAMBDA^2 + LAMBDA + 1 == 0

assert Integer(LAMBDA)*G == C(BETA*G[0], G[1])
