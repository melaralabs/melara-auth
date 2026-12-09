export class MelaraAuthError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(code: string, message: string, status: number = 400, options?: ErrorOptions) {
    super(message, options);
    this.name = 'MelaraAuthError';
    this.code = code;
    this.status = status;
  }
}

export class MelaraAuthConfigError extends MelaraAuthError {
  constructor(code: string, message: string, options?: ErrorOptions) {
    super(code, message, 500, options);
    this.name = 'MelaraAuthConfigError';
  }
}

export class MelaraAuthVerificationError extends MelaraAuthError {
  constructor(code: string, message: string, options?: ErrorOptions) {
    super(code, message, 401, options);
    this.name = 'MelaraAuthVerificationError';
  }
}

export class MelaraAuthCsrfError extends MelaraAuthError {
  constructor(code: string, message: string, status: number = 403, options?: ErrorOptions) {
    super(code, message, status, options);
    this.name = 'MelaraAuthCsrfError';
  }
}
