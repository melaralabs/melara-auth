declare module '*.md?raw' {
  const content: string;
  export default content;
}

declare module 'react-dom/server' {
  import type { ReactNode } from 'react';
  export function renderToStaticMarkup(element: ReactNode): string;
}
