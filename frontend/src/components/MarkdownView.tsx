/**
 * Rendered markdown viewer for SOC reports (react-markdown + remark-gfm).
 * Keeps the raw markdown read path (download/diff) unchanged — this is
 * presentation only, styled to the cyber panel theme.
 */

import ReactMarkdown from 'react-markdown'
import remarkGfm from 'remark-gfm'

const components = {
  h1: ({ children }: { children?: React.ReactNode }) => (
    <h1 className="text-xl font-bold text-cyber-primary border-b border-cyber-primary/20 pb-2 mb-4">
      {children}
    </h1>
  ),
  h2: ({ children }: { children?: React.ReactNode }) => (
    <h2 className="text-lg font-semibold text-gray-100 mt-6 mb-2">{children}</h2>
  ),
  h3: ({ children }: { children?: React.ReactNode }) => (
    <h3 className="text-base font-semibold text-gray-200 mt-5 mb-2">{children}</h3>
  ),
  h4: ({ children }: { children?: React.ReactNode }) => (
    <h4 className="text-sm font-semibold text-gray-300 mt-4 mb-1">{children}</h4>
  ),
  p: ({ children }: { children?: React.ReactNode }) => (
    <p className="text-gray-300 mt-2 mb-3 leading-relaxed">{children}</p>
  ),
  ul: ({ children }: { children?: React.ReactNode }) => (
    <ul className="list-disc pl-6 mt-2 mb-3 text-gray-300 space-y-1">{children}</ul>
  ),
  ol: ({ children }: { children?: React.ReactNode }) => (
    <ol className="list-decimal pl-6 mt-2 mb-3 text-gray-300 space-y-1">{children}</ol>
  ),
  li: ({ children }: { children?: React.ReactNode }) => <li>{children}</li>,
  a: (props: React.AnchorHTMLAttributes<HTMLAnchorElement>) => (
    <a
      {...props}
      target="_blank"
      rel="noreferrer"
      className="text-cyber-primary underline underline-offset-2 hover:text-cyber-secondary"
    />
  ),
  code: (props: React.HTMLAttributes<HTMLElement>) => (
    <code
      {...props}
      className="px-1.5 py-0.5 bg-cyber-dark rounded text-cyber-secondary font-mono text-xs"
    />
  ),
  pre: ({ children }: { children?: React.ReactNode }) => (
    <pre className="bg-cyber-dark border border-cyber-primary/10 rounded-lg p-4 my-3 overflow-x-auto text-xs font-mono text-gray-300">
      {children}
    </pre>
  ),
  table: ({ children }: { children?: React.ReactNode }) => (
    <div className="my-3 overflow-x-auto">
      <table className="w-full text-sm border-collapse">{children}</table>
    </div>
  ),
  thead: ({ children }: { children?: React.ReactNode }) => <thead>{children}</thead>,
  tbody: ({ children }: { children?: React.ReactNode }) => <tbody>{children}</tbody>,
  tr: ({ children }: { children?: React.ReactNode }) => (
    <tr className="border-b border-cyber-primary/10">{children}</tr>
  ),
  th: (props: React.ThHTMLAttributes<HTMLTableCellElement>) => (
    <th
      {...props}
      className="px-3 py-2 text-left font-semibold text-gray-200 bg-cyber-primary/5 border border-cyber-primary/15"
    />
  ),
  td: (props: React.TdHTMLAttributes<HTMLTableCellElement>) => (
    <td {...props} className="px-3 py-2 text-gray-300 border border-cyber-primary/10" />
  ),
  blockquote: ({ children }: { children?: React.ReactNode }) => (
    <blockquote className="border-l-4 border-cyber-primary/40 pl-4 my-3 text-gray-400 italic">
      {children}
    </blockquote>
  ),
  hr: () => <hr className="border-cyber-primary/20 my-4" />,
  strong: ({ children }: { children?: React.ReactNode }) => (
    <strong className="text-gray-100 font-semibold">{children}</strong>
  ),
  em: ({ children }: { children?: React.ReactNode }) => <em className="italic">{children}</em>,
}

export default function MarkdownView({ markdown }: { markdown: string }) {
  return (
    <div className="prose-none text-sm">
      <ReactMarkdown remarkPlugins={[remarkGfm]} components={components}>
        {markdown}
      </ReactMarkdown>
    </div>
  )
}