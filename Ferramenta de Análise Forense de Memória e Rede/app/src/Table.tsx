import { CaretDown, CaretRight, CaretUp } from '@phosphor-icons/react';
import { useLayoutEffect, useRef, useState, type CSSProperties, type KeyboardEvent, type ReactNode } from 'react';
import type { Row } from './analysis';

export interface Column<T> { key: string; label: string; width: string; mono?: boolean; value: (item: T) => string | number; render?: (item: T) => ReactNode }
export interface Sort { key: string; down: boolean }
interface Props<T> {
  label: string; columns: Column<T>[]; rows: Row<T>[]; sort?: Sort; onSort: (sort?: Sort) => void;
  selected?: string; onSelect: (row: Row<T>) => void; tree?: boolean; isClosed?: (item: T) => boolean; onToggle?: (item: T) => void; mark: (row: Row<T>) => ReactNode;
}

const ROW = 36;
const EXTRA = 8;

/** Só desenha as linhas visíveis, então dez mil linhas custam o mesmo que trinta. */
export function Table<T>({ label, columns, rows, sort, onSort, selected, onSelect, tree, isClosed, onToggle, mark }: Props<T>) {
  const box = useRef<HTMLDivElement>(null);
  const [view, setView] = useState({ top: 0, height: 600 });
  const index = rows.findIndex((r) => r.id === selected);
  const start = Math.max(0, Math.floor(view.top / ROW) - EXTRA);
  const end = Math.min(rows.length, Math.ceil((view.top + view.height) / ROW) + EXTRA);

  useLayoutEffect(() => {
    const element = box.current!;
    const measure = () => setView({ top: element.scrollTop, height: element.clientHeight });
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);
  useLayoutEffect(() => {
    const element = box.current!;
    if (index < 0) return;
    const top = index * ROW;
    const visible = element.clientHeight - ROW; // O cabeçalho fica fixo por cima
    if (top < element.scrollTop) element.scrollTop = top;
    else if (top + ROW > element.scrollTop + visible) element.scrollTop = top + ROW - visible;
  }, [index]);

  function onKeyDown(event: KeyboardEvent) {
    if (event.target !== box.current) return;
    const page = Math.max(1, Math.floor(view.height / ROW) - 2);
    const current = rows[index];
    const moves: Record<string, number> = { ArrowDown: index + 1, ArrowUp: index - 1, PageDown: index + page, PageUp: index - page, Home: 0, End: rows.length - 1 };
    if (tree && current?.children && isClosed && onToggle && (event.key === 'ArrowLeft' || event.key === 'ArrowRight')) {
      event.preventDefault();
      if (isClosed(current.item) === (event.key === 'ArrowRight')) onToggle(current.item);
      return;
    }
    if (!(event.key in moves) || !rows.length) return;
    event.preventDefault();
    onSelect(rows[Math.min(rows.length - 1, Math.max(0, moves[event.key]))]);
  }
  const nextSort = (key: string): Sort | undefined => (sort?.key !== key ? { key, down: false } : sort.down ? undefined : { key, down: true });
  const cells = { gridTemplateColumns: `30px ${columns.map((c) => c.width).join(' ')}` } as CSSProperties;

  return (
    <div ref={box} className="table" role={tree ? 'treegrid' : 'grid'} aria-label={label} aria-rowcount={rows.length + 1} tabIndex={0}
      aria-activedescendant={index >= start && index < end ? `row-${selected}` : undefined}
      onKeyDown={onKeyDown} onScroll={(e) => setView({ top: e.currentTarget.scrollTop, height: e.currentTarget.clientHeight })}>
      <div className="table-head" role="row" aria-rowindex={1} style={cells}>
        <span role="columnheader"><span className="sr-only">Severidade do achado</span></span>
        {columns.map((c) => {
          const active = sort?.key === c.key;
          return (
            <span key={c.key} role="columnheader" aria-sort={active ? (sort.down ? 'descending' : 'ascending') : undefined}>
              <button onClick={() => onSort(nextSort(c.key))}>{c.label}{active && (sort.down ? <CaretDown size={12} weight="bold" /> : <CaretUp size={12} weight="bold" />)}</button>
            </span>
          );
        })}
      </div>
      <div role="rowgroup" className="table-body" style={{ height: rows.length * ROW }}>
        {rows.slice(start, end).map((row, i) => (
          <div key={row.id} id={`row-${row.id}`} role="row" aria-rowindex={start + i + 2} aria-selected={row.id === selected} className="table-row"
            aria-level={tree ? row.level + 1 : undefined} aria-expanded={tree && row.children ? !isClosed?.(row.item) : undefined}
            style={{ ...cells, top: (start + i) * ROW }} onClick={() => onSelect(row)}>
            <span role="gridcell">{mark(row)}</span>
            {columns.map((c, n) => (
              <span key={c.key} role="gridcell" className={c.mono ? 'mono' : undefined} style={tree && n === 0 ? { paddingLeft: Math.min(row.level, 10) * 16 } : undefined}>
                {tree && n === 0 && (row.children
                  ? <button className="toggle" tabIndex={-1} aria-hidden="true" onClick={(e) => { e.stopPropagation(); onToggle?.(row.item); }}>{isClosed?.(row.item) ? <CaretRight size={12} /> : <CaretDown size={12} />}</button>
                  : <i className="toggle" />)}
                <span className="cell-text">{c.render ? c.render(row.item) : c.value(row.item)}</span>
              </span>
            ))}
          </div>
        ))}
      </div>
    </div>
  );
}
