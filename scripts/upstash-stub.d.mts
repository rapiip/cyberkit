import type { Server } from 'node:http';

export interface StubOptions {
  host?: string;
  port?: number;
  token?: string;
  dataFile?: string;
}

export interface RunningStub {
  url: string;
  token: string;
  port: number;
  server: Server;
  close(): Promise<void>;
}

export declare function startUpstashStub(options?: StubOptions): Promise<RunningStub>;
export declare const STUB_DATA_FILE: string;
export declare function removeUpstashStubData(dataFile?: string): void;
