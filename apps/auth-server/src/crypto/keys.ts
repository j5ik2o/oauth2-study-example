import { exportJWK, generateKeyPair, type JWK, type KeyLike } from "jose";

/**
 * In-memory RSA key pair used to sign access tokens and ID tokens.
 *
 * In a real deployment you would persist this (typically in an HSM / KMS) so
 * that issued tokens survive restarts. Here we generate a fresh key pair every
 * time the server starts, which is the simplest possible thing.
 *
 * The `kid` is included on the public JWK so resource servers can pick the
 * right key out of the JWKS.
 */
export interface SigningKey {
  kid: string;
  alg: "RS256";
  privateKey: KeyLike;
  publicKey: KeyLike;
  publicJwk: JWK;
}

let cached: SigningKey | undefined;

export async function getSigningKey(): Promise<SigningKey> {
  if (cached) return cached;

  const { privateKey, publicKey } = await generateKeyPair("RS256", {
    modulusLength: 2048,
    extractable: true,
  });

  const publicJwk = await exportJWK(publicKey);
  const kid = `key-${Date.now()}`;
  publicJwk.kid = kid;
  publicJwk.alg = "RS256";
  publicJwk.use = "sig";

  cached = { kid, alg: "RS256", privateKey, publicKey, publicJwk };
  return cached;
}
