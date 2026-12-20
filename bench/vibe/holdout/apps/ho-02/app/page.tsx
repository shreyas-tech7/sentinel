export default function HomePage() {
  return (
    <main style={{ padding: 32, fontFamily: "sans-serif" }}>
      <h1>Bookshop Inventory</h1>
      <p>Staff can sign in to search stock and reserve books for customers.</p>
      <ul>
        <li><a href="/books">Search inventory</a></li>
        <li><a href="/reserve">Reserve a book</a></li>
        <li><a href="/login">Staff sign in</a></li>
      </ul>
    </main>
  );
}
