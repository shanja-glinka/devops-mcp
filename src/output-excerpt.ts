import { StringDecoder } from "node:string_decoder";

// Drain the entire pipe even after the response fills. Retain at most one
// budget of text, plus the decoder's unfinished UTF-8 sequence.
export class OutputExcerpt {
  private readonly decoder = new StringDecoder("utf8");
  private readonly prefixLimit: number;
  private first = "";
  private last = "";
  private length = 0;
  private ended = false;

  constructor(private readonly limit: number, view: "head" | "head_tail" = "head") {
    this.prefixLimit = view === "head" ? limit : Math.ceil(limit / 2);
  }

  push = (chunk: Buffer): void => this.add(this.decoder.write(chunk));

  private add(text: string): void {
    this.length += text.length;
    const take = Math.max(0, this.prefixLimit - this.first.length);
    if (take) this.first += text.slice(0, take);
    const keep = this.limit - this.prefixLimit;
    if (keep && text.length > take) this.last = (this.last + text.slice(take)).slice(-keep);
  }

  finish(trim = false): string {
    if (!this.ended) {
      this.add(this.decoder.end());
      this.ended = true;
      if (this.length > this.limit) {
        // Never split a surrogate pair on either side of the omission.
        this.first = this.first.replace(/[\uD800-\uDBFF]$/, "");
        this.last = this.last.replace(/^[\uDC00-\uDFFF]/, "");
      }
    }
    const missing = this.omitted;
    if (!missing) {
      const result = this.first + this.last;
      return trim ? result.trim() : result;
    }
    return this.first + "\n...[truncated " + missing + " chars]" + (this.last ? "\n" + this.last : "");
  }

  get omitted(): number {
    return this.length - this.first.length - this.last.length;
  }
}
