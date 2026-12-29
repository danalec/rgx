// SPDX-License-Identifier: AGPL-3.0-only

//! End-to-end CLI routing tests for HDF5-based scientific formats (netCDF-4,
//! MATLAB v7.0/v7.3) and classic netCDF-3 / MATLAB v5 disambiguation.

use std::path::{Path, PathBuf};
use std::process::Command;

struct Case {
    format: &'static str,
    fixture: &'static str,
    adapter: &'static str,
    carries: &'static str,
}

const CASES: &[Case] = &[
    Case {
        format: "netCDF-4 (names in a fractal heap)",
        fixture: "crates/rgx-adapters-tabular/testdata/netcdf4-fractal-heap.nc",
        adapter: "hdf5",
        carries: "link: Dr: dimension scale: float32",
    },
    Case {
        format: "netCDF-4 (names in a continuation chunk)",
        fixture: "crates/rgx-adapters-tabular/testdata/netcdf4-irish-rover.nc",
        adapter: "hdf5",
        carries: "link: cargo: committed datatype: enum",
    },
    Case {
        format: "netCDF-4 (the values of the variables)",
        fixture: "crates/rgx-adapters-tabular/testdata/netcdf4-compact-links.nc",
        adapter: "hdf5",
        carries: r"value: var\[0\] = \{x: 1, y: -2\}",
    },
    Case {
        format: "netCDF-4 (a group and a dimension)",
        fixture: "crates/rgx-adapters-tabular/testdata/netcdf4-provenance.nc",
        adapter: "hdf5",
        carries: "link: subgroup: group",
    },
    Case {
        format: "netCDF-4 (names in the object header)",
        fixture: "crates/rgx-adapters-tabular/testdata/netcdf4-compact-links.nc",
        adapter: "hdf5",
        carries: "link: var: dataset: compound",
    },
    Case {
        format: "netCDF-4 (the file's own attributes)",
        fixture: "crates/rgx-adapters-tabular/testdata/netcdf4-fractal-heap.nc",
        adapter: "hdf5",
        carries: "attribute: <root>: Gb = -128, 127",
    },
    Case {
        format: "netCDF-4 (the attribute of a member)",
        fixture: "crates/rgx-adapters-tabular/testdata/netcdf4-provenance.nc",
        adapter: "hdf5",
        carries: "attribute: int_var: int_attr = 17",
    },
    Case {
        format: "netCDF-4 (the attribute that marks a dimension)",
        fixture: "crates/rgx-adapters-tabular/testdata/netcdf4-irish-rover.nc",
        adapter: "hdf5",
        carries: "attribute: dim: CLASS = DIMENSION_SCALE",
    },
    Case {
        format: "netCDF-4 (the members of an enumeration)",
        fixture: "crates/rgx-adapters-tabular/testdata/netcdf4-irish-rover.nc",
        adapter: "hdf5",
        carries: "member: cargo: dogs = 5000000",
    },
    Case {
        format: "netCDF-4 (the members of a compound)",
        fixture: "crates/rgx-adapters-tabular/testdata/netcdf4-compact-links.nc",
        adapter: "hdf5",
        carries: "member: cmp_t: y = float64",
    },
    Case {
        format: "MATLAB v7.3",
        fixture: "crates/rgx-adapters-tabular/testdata/matlab-v7.mat",
        adapter: "hdf5",
        carries: "user block: MATLAB 7.3 MAT-file",
    },
    Case {
        format: "MATLAB v7.0 with an HDF5 payload",
        fixture: "crates/rgx-adapters-tabular/testdata/matlab-v70-hdf5.mat",
        adapter: "hdf5",
        carries: "link: testdouble: dataset: float64",
    },
    Case {
        format: "MATLAB v7.3 (little-endian, schema 1.00)",
        fixture: "crates/rgx-adapters-tabular/testdata/matlab-v73.mat",
        adapter: "hdf5",
        carries: "link: d: dataset: float64",
    },
    // The two that must NOT go to the HDF5 reader.
    Case {
        format: "netCDF classic",
        fixture: "crates/rgx-adapters-tabular/testdata/netcdf3-360-day.nc",
        adapter: "netcdf",
        carries: "dim time = 2300",
    },
    Case {
        format: "netCDF classic (the values of the variables)",
        fixture: "crates/rgx-adapters-tabular/testdata/netcdf3-360-day.nc",
        adapter: "netcdf",
        carries: r"value time\[2299\] = 2299",
    },
    Case {
        format: "MATLAB v5",
        fixture: "crates/rgx-adapters-tabular/testdata/matlab-v5.mat",
        adapter: "mat",
        carries: "easy: struct",
    },
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn matches(pattern: &str, file: &Path) -> Vec<(String, String)> {
    let out = Command::new(env!("CARGO_BIN_EXE_rgx"))
        .args(["--json", "-a", pattern])
        .arg(file)
        .output()
        .expect("rgx runs");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut found = Vec::new();
    for line in text.lines().filter(|l| l.contains("\"type\":\"match\"")) {
        let take = |key: &str| -> Option<String> {
            let at = line.find(key)?;
            let rest = &line[at + key.len()..];
            let end = rest.find('"')?;
            Some(rest[..end].to_string())
        };
        if let Some(t) = take("\"text\":\"") {
            let a = take("\"adapter\":\"").unwrap_or_else(|| "raw".to_string());
            found.push((a, t));
        }
    }
    found
}

#[test]
fn every_hdf5_based_format_reaches_the_reader_that_understands_it() {
    for case in CASES {
        let file = repo_root().join(case.fixture);
        assert!(file.is_file(), "{} is missing", case.fixture);
        let hits = matches(case.carries, &file);
        assert!(
            !hits.is_empty(),
            "{}: the pattern {:?} was not found at all",
            case.format,
            case.carries
        );
        let adapters: Vec<&str> = hits.iter().map(|(a, _)| a.as_str()).collect();
        assert!(
            adapters.contains(&case.adapter),
            "{}: expected {:?} to answer, got {adapters:?}",
            case.format,
            case.adapter
        );
    }
}

/// Non-HDF5 bytes renamed to `.h5` are declined by the HDF5 reader and fall through to raw search.
#[test]
fn the_hdf5_reader_is_the_one_that_declines() {
    let root = repo_root();
    std::fs::create_dir_all(root.join("target")).unwrap();
    let v73 = root.join("crates/rgx-adapters-tabular/testdata/matlab-v7.mat");
    let v5 = root.join("crates/rgx-adapters-tabular/testdata/matlab-v5.mat");

    // the v7.3 bytes under a .h5 name: the HDF5 reader answers
    let v73_as_h5 = root.join("target").join("rgx-scientific-probe.h5");
    std::fs::write(&v73_as_h5, std::fs::read(&v73).unwrap()).unwrap();
    let adapters: Vec<String> = matches("MATLAB", &v73_as_h5)
        .into_iter()
        .map(|(a, _)| a)
        .collect();
    assert!(
        adapters.iter().any(|a| a == "hdf5"),
        "the v7.3 bytes under a .h5 name must reach the HDF5 reader, got {adapters:?}"
    );

    // the v5 bytes under the same name: the HDF5 reader declines them, and
    // the file answers as its own bytes
    let v5_as_h5 = root.join("target").join("rgx-scientific-probe-v5.h5");
    std::fs::write(&v5_as_h5, std::fs::read(&v5).unwrap()).unwrap();
    let adapters: Vec<String> = matches("MATLAB", &v5_as_h5)
        .into_iter()
        .map(|(a, _)| a)
        .collect();
    assert!(
        !adapters.iter().any(|a| a == "hdf5"),
        "the HDF5 reader answered a file that is not HDF5: {adapters:?}"
    );
    assert!(
        adapters.iter().any(|a| a == "raw"),
        "the file must stay searchable as its own bytes, got {adapters:?}"
    );
}
