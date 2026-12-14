package com.shadownetx;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

/**
 * Generic store that keeps objects in a map. The lambda passed to the constructor says how to find an
 * object's key. Works for String, Integer, User or any other type (see RepositoryTest).
 */
public class InMemoryRepository<T, ID> implements Repository<T, ID> {
    private final Map<ID, T> items = new LinkedHashMap<>();
    private final Function<T, ID> keyOf;

    public InMemoryRepository(Function<T, ID> keyOf) { this.keyOf = keyOf; }

    public void store(T item) { items.put(keyOf.apply(item), item); }

    public boolean remove(ID id) { return items.remove(id) != null; }

    @Override public Optional<T> findById(ID id) { return Optional.ofNullable(items.get(id)); }

    @Override public List<T> findAll() { return new ArrayList<>(items.values()); }

    @Override public long count() { return items.size(); }
}
