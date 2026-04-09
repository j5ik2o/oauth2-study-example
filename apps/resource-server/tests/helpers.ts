import { createServer, type Server } from "node:http";
import { exportJWK, generateKeyPair, SignJWT, type JWK, type KeyLike } from "jose";

export interface TestKeySet {
  privateKey: KeyLike;
  publicJwk: JWK;
  kid: string;
  jwksServer: Server;
  jwksUri: string;
  close: () => Promise<void>;
}

/**
 * Spins up a tiny HTTP server that serves a JWKS document for a freshly
 * generated RSA key pair. Returns the private key so tests can sign JWTs that
 * the resource server will accept.
 */
export async function startJwksServer(): Promise<TestKeySet> {
  const { privateKey, publicKey } = await generateKeyPair("RS256", {
    modulusLength: 2048,
    extractable: true,
  });
  const publicJwk = await exportJWK(publicKey);
  const kid = `test-key-${Date.now()}`;
  publicJwk.kid = kid;
  publicJwk.alg = "RS256";
  publicJwk.use = "sig";

  const server = createServer((req, res) => {
    if (req.url === "/.well-known/jwks.json") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ keys: [publicJwk] }));
      return;
    }
    res.writeHead(404).end();
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const address = server.address();
  if (!address || typeof address === "string") {
    throw new Error("failed to bind jwks test server");
  }
  const jwksUri = `http://127.0.0.1:${address.port}/.well-known/jwks.json`;

  return {
    privateKey,
    publicJwk,
    kid,
    jwksServer: server,
    jwksUri,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

export async function signTestAccessToken(args: {
  privateKey: KeyLike;
  kid: string;
  sub: string;
  scope: string;
  issuer: string;
  audience: string;
  expiresIn?: number;
}): Promise<string> {
  const expiresIn = args.expiresIn ?? 600;
  return new SignJWT({ scope: args.scope, client_id: "study-client" })
    .setProtectedHeader({ alg: "RS256", kid: args.kid, typ: "at+jwt" })
    .setIssuer(args.issuer)
    .setSubject(args.sub)
    .setAudience(args.audience)
    .setIssuedAt()
    .setExpirationTime(`${expiresIn}s`)
    .setJti(`jti-${Math.random().toString(36).slice(2)}`)
    .sign(args.privateKey);
}
