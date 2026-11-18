import {
  type ColumnDef,
  createColumnHelper,
  createSortedRowModel,
  type RowData,
  rowSortingFeature,
  type SortingState,
  sortFn_alphanumeric,
  sortFn_basic,
  tableFeatures,
  useTable,
} from "@tanstack/react-table";
import { ArrowDown, ArrowUp } from "lucide-react";
import { useEffect, useState } from "react";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { cn } from "@/lib/utils";

/** The table features every warden table uses: client-side sorting. */
export const features = tableFeatures({
  rowSortingFeature,
  sortedRowModel: createSortedRowModel(),
  sortFns: { basic: sortFn_basic, alphanumeric: sortFn_alphanumeric },
});

export type Features = typeof features;
// biome-ignore lint/suspicious/noExplicitAny: column value types vary per column
export type Column<T extends RowData> = ColumnDef<Features, T, any>;
export const columnHelper = <T extends RowData>() => createColumnHelper<Features, T>();

function isTyping(e: KeyboardEvent): boolean {
  const el = e.target as HTMLElement | null;
  return !!el && (["INPUT", "TEXTAREA", "SELECT"].includes(el.tagName) || el.isContentEditable);
}

/**
 * A sortable table over rows already in memory. With onOpen it is also
 * keyboard-navigable: j / k move the highlight, Enter opens the row.
 */
export function DataTable<T extends RowData>({
  data,
  columns,
  getRowId,
  onOpen,
  initialSort = [],
  className,
}: {
  data: T[];
  columns: Column<T>[];
  getRowId: (row: T) => string;
  onOpen?: (row: T) => void;
  initialSort?: SortingState;
  className?: string;
}) {
  const [sorting, setSorting] = useState<SortingState>(initialSort);
  const table = useTable({
    features,
    data,
    columns,
    getRowId,
    state: { sorting },
    onSortingChange: setSorting,
  });
  const rows = table.getRowModel().rows;
  const [cursor, setCursor] = useState(0);
  const at = Math.min(cursor, Math.max(0, rows.length - 1));

  useEffect(() => {
    if (!onOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (isTyping(e) || e.metaKey || e.ctrlKey || e.altKey) return;
      if (e.key === "j") setCursor(Math.min(at + 1, Math.max(0, rows.length - 1)));
      if (e.key === "k") setCursor(Math.max(at - 1, 0));
      const row = rows[at];
      if (e.key === "Enter" && row) onOpen(row.original);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [rows, at, onOpen]);

  return (
    <Table className={cn("text-[13px]", className)}>
      <TableHeader>
        {table.getHeaderGroups().map((group) => (
          <TableRow key={group.id} className="hover:bg-transparent">
            {group.headers.map((header) => {
              const sorted = header.column.getIsSorted();
              const canSort = header.column.getCanSort();
              const meta = header.column.columnDef.meta as { align?: "right" } | undefined;
              return (
                <TableHead
                  key={header.id}
                  aria-sort={sorted === "asc" ? "ascending" : sorted === "desc" ? "descending" : undefined}
                  className={cn(
                    "h-8 px-3 text-[11px] font-medium tracking-wide text-muted-foreground uppercase",
                    meta?.align === "right" && "text-right",
                  )}
                >
                  {header.isPlaceholder ? null : canSort ? (
                    <button
                      type="button"
                      onClick={header.column.getToggleSortingHandler()}
                      className={cn(
                        "inline-flex cursor-pointer items-center gap-1 uppercase hover:text-foreground",
                        sorted && "text-foreground",
                      )}
                    >
                      <table.FlexRender header={header} />
                      {sorted === "asc" && <ArrowUp className="size-3" />}
                      {sorted === "desc" && <ArrowDown className="size-3" />}
                    </button>
                  ) : (
                    <table.FlexRender header={header} />
                  )}
                </TableHead>
              );
            })}
          </TableRow>
        ))}
      </TableHeader>
      <TableBody>
        {rows.map((row, i) => (
          <TableRow
            key={row.id}
            data-state={onOpen && i === at ? "selected" : undefined}
            className={cn("border-border/60", onOpen && "cursor-pointer")}
            onMouseEnter={onOpen ? () => setCursor(i) : undefined}
            onClick={onOpen ? () => onOpen(row.original) : undefined}
          >
            {row.getAllCells().map((cell) => {
              const meta = cell.column.columnDef.meta as { align?: "right"; className?: string } | undefined;
              return (
                <TableCell
                  key={cell.id}
                  className={cn("px-3 py-1.5", meta?.align === "right" && "text-right", meta?.className)}
                >
                  <table.FlexRender cell={cell} />
                </TableCell>
              );
            })}
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}
