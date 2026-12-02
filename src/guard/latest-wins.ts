/**
 * Runs one command at a time; while one is in flight, newer requests replace the one waiting, so a
 * burst of requests (HomeKit controllers flushing queued taps) becomes at most two commands. Every
 * caller's promise settles with the outcome of the command that finally ran in its place.
 */
export class LatestWins<T> {
  private running = false;
  private next?: { value: T; waiters: { resolve: () => void; reject: (e: Error) => void }[] };

  constructor(
    private readonly run: (value: T) => Promise<void>,
    /** Checked just before running: true drops the request (e.g. the Guard is already in that mode). */
    private readonly skip: (value: T) => boolean = () => false,
    private readonly onSuperseded: (dropped: T, by: T) => void = () => {},
  ) {}

  submit(value: T): Promise<void> {
    return new Promise((resolve, reject) => {
      if (this.next) {
        this.onSuperseded(this.next.value, value);
        this.next.value = value;
        this.next.waiters.push({ resolve, reject });
      } else {
        this.next = { value, waiters: [{ resolve, reject }] };
      }
      if (!this.running) void this.drain();
    });
  }

  private async drain(): Promise<void> {
    this.running = true;
    while (this.next) {
      const { value, waiters } = this.next;
      this.next = undefined;
      try {
        if (!this.skip(value)) await this.run(value);
        for (const w of waiters) w.resolve();
      } catch (e) {
        for (const w of waiters) w.reject(e as Error);
      }
    }
    this.running = false;
  }
}
