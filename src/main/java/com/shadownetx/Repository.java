package com.shadownetx;

import java.sql.SQLException;
import java.util.List;
import java.util.Optional;

/** Generic read-only repository: T is the object type, ID is the type of its key. */
public interface Repository<T, ID> {
    Optional<T> findById(ID id) throws SQLException;

    List<T> findAll() throws SQLException;

    default long count() throws SQLException { return findAll().size(); }
}
