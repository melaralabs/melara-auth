'use client';

import {
  type CSSProperties,
  cloneElement,
  createElement,
  isValidElement,
  type ReactElement,
  type Ref,
} from 'react';

export type RenderProp<
  Props extends Record<string, unknown> = Record<string, unknown>,
  State = Record<string, unknown>,
> = ReactElement | ((props: Props, state: State) => ReactElement);

function assignRef<T>(ref: Ref<T> | undefined, value: T | null): void {
  if (!ref) {
    return;
  }
  if (typeof ref === 'function') {
    ref(value);
  } else {
    (ref as { current: T | null }).current = value;
  }
}

export function composeRefs<T>(...refs: Array<Ref<T> | undefined>): Ref<T> {
  return (value: T | null) => {
    for (const ref of refs) {
      assignRef(ref, value);
    }
  };
}

function mergeElementProps(
  baseProps: Record<string, unknown>,
  overrideProps: Record<string, unknown>,
): Record<string, unknown> {
  const merged: Record<string, unknown> = { ...baseProps, ...overrideProps };

  const baseClass = typeof baseProps.className === 'string' ? baseProps.className : '';
  const overrideClass = typeof overrideProps.className === 'string' ? overrideProps.className : '';
  if (baseClass && overrideClass) {
    merged.className = `${baseClass} ${overrideClass}`;
  }

  if (baseProps.style && overrideProps.style) {
    merged.style = {
      ...(baseProps.style as CSSProperties),
      ...(overrideProps.style as CSSProperties),
    };
  }

  for (const key of Object.keys(overrideProps)) {
    const baseVal = baseProps[key];
    const overrideVal = overrideProps[key];
    if (
      key.startsWith('on') &&
      typeof baseVal === 'function' &&
      typeof overrideVal === 'function'
    ) {
      merged[key] = (...args: unknown[]) => {
        (overrideVal as (...a: unknown[]) => void)(...args);
        (baseVal as (...a: unknown[]) => void)(...args);
      };
    }
  }

  const baseRef = baseProps.ref as Ref<unknown> | undefined;
  const overrideRef = overrideProps.ref as Ref<unknown> | undefined;
  if (baseRef && overrideRef) {
    merged.ref = composeRefs(baseRef, overrideRef);
  }

  return merged;
}

export function renderElement<Props extends Record<string, unknown>, State>(
  defaultTag: string,
  render: RenderProp<Props, State> | undefined,
  props: Props,
  state: State,
): ReactElement {
  if (render === undefined) {
    return createElement(defaultTag, props);
  }
  if (typeof render === 'function') {
    return render(props, state);
  }
  if (isValidElement(render)) {
    const elProps = render.props as Record<string, unknown>;
    const hasPropRef = Object.prototype.propertyIsEnumerable.call(elProps, 'ref');
    const elementRef = (hasPropRef ? elProps.ref : (render as { ref?: Ref<unknown> }).ref) as
      | Ref<unknown>
      | undefined;
    const overrideProps = elementRef ? { ...elProps, ref: elementRef } : elProps;
    const merged = mergeElementProps(props, overrideProps);
    return cloneElement(render, merged);
  }
  return createElement(defaultTag, props);
}
