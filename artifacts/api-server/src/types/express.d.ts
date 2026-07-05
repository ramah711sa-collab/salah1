import type { RequestUser } from "../modules/auth/types/index";

declare global {
  namespace Express {
    interface Request {
      user?: RequestUser;
    }
  }
}

export {};
