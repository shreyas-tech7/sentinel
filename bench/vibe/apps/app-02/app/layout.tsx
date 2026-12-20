import type { Metadata } from 'next'

export const metadata: Metadata = {
  title: 'InvoiceFlow',
  description: 'Simple invoices for freelancers',
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  )
}
