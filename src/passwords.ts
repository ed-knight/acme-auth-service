import bcrypt from "bcryptjs";

export class Passwords {
  // Verified against when the account doesn't exist, so "unknown email" and
  // "wrong password" take about the same time and can't be told apart by timing.
  private readonly dummyHash: string;

  constructor(private readonly rounds: number) {
    this.dummyHash = bcrypt.hashSync("not-a-real-password", rounds);
  }

  hash(plain: string): Promise<string> {
    return bcrypt.hash(plain, this.rounds);
  }

  verify(plain: string, hash: string): Promise<boolean> {
    return bcrypt.compare(plain, hash);
  }

  /** Burns the same CPU as a real verification. Always resolves to false. */
  async verifyAgainstDummy(plain: string): Promise<false> {
    await bcrypt.compare(plain, this.dummyHash);
    return false;
  }
}
