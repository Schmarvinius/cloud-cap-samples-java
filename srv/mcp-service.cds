using {my.bookshop as bookshop} from '../db/books';
using {my.bookshop as reviews} from '../db/reviews';
using {my.bookshop as orders} from '../db/orders';
using {my.bookshop as notes} from '../db/notes';

@requires: 'any'
@path: 'mcp'
service MCPService {

  // Books: anyone can read, only authenticated users can create/update, admins can delete
  @restrict: [
    { grant: 'READ', to: 'any' },
    { grant: ['CREATE', 'UPDATE'], to: 'authenticated-user' },
    { grant: 'DELETE', to: 'admin' }
  ]
  entity Books as projection on bookshop.Books excluding { createdBy, modifiedBy };

  // Authors: public read, admin-only write
  @restrict: [
    { grant: 'READ', to: 'any' },
    { grant: ['CREATE', 'UPDATE', 'DELETE'], to: 'admin' }
  ]
  entity Authors as projection on bookshop.Authors;

  // Reviews: users can read all, but only write their own; admins have full access
  @restrict: [
    { grant: 'READ' },
    { grant: ['CREATE', 'UPDATE', 'DELETE'], to: 'authenticated-user', where: 'createdBy = $user' },
    { grant: '*', to: 'admin' }
  ]
  entity Reviews as projection on reviews.Reviews;

  // Orders: customers see only their own, admins see all
  @restrict: [
    { grant: '*', to: 'admin' },
    { grant: 'READ', to: 'authenticated-user', where: 'buyer = $user' },
    { grant: 'CREATE', to: 'authenticated-user' }
  ]
  entity Orders as projection on orders.Orders;

  // OrderItems: access follows parent order restrictions
  @restrict: [
    { grant: '*', to: 'admin' },
    { grant: 'READ', to: 'authenticated-user' }
  ]
  entity OrderItems as projection on orders.OrderItems;

  // Genres: public read-only, admin-managed
  @readonly
  entity Genres as projection on bookshop.Genres;

  // Notes: only authenticated users, no anonymous access
  @restrict: [
    { grant: '*', to: 'authenticated-user' }
  ]
  entity Notes as projection on notes.Notes;

  // ---------------------------------------------------------------
  // Unbound actions and functions
  // ---------------------------------------------------------------

  // Public: anyone can call
  function getBookCount() returns Integer;

  // Requires authentication
  @requires: 'authenticated-user'
  action submitOrder(book: Books:ID, quantity: Integer) returns {
    stock: Integer;
    orderID: UUID;
  };

  // Admin-only action
  @requires: 'admin'
  action restockBook(book: Books:ID, quantity: Integer) returns {
    newStock: Integer
  };

  // Admin-only: bulk operations
  @requires: 'admin'
  action bulkUpdatePrices(genre: Genres:ID, percentage: Decimal) returns Integer;

  // Authenticated user function
  @requires: 'authenticated-user'
  function getMyOrders() returns array of Orders;

  // Admin-only analytics
  @requires: 'admin'
  function getTopRatedBooks(limit: Integer) returns array of Books;

  // ---------------------------------------------------------------
  // Bound actions and functions on entities
  // ---------------------------------------------------------------

  extend Books with actions {
    // Authenticated users can add reviews to books
    @requires: 'authenticated-user'
    action addReview(rating: Integer, title: String, text: String) returns Reviews;

    // Anyone can check stock
    function checkStock() returns { available: Boolean; stock: Integer };
  };

  extend Orders with actions {
    // Only admin can cancel orders
    @requires: 'admin'
    action cancel() returns Boolean;

    // Order owner can add items
    @requires: 'authenticated-user'
    action addItem(book: Books:ID, quantity: Integer) returns OrderItems;
  };

}

// Annotate the service for MCP protocol exposure
annotate MCPService with @mcp;
