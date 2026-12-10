#ifndef DDOS_DT_INTEGER_H
#define DDOS_DT_INTEGER_H

#include <linux/types.h>

#define DT_NUM_FEATURES 20

/* Integer Decision Tree generated from scikit-learn.
 * Input: 20 ordered float32 values encoded as __u32.
 * Output: original sklearn class labels.
 */

static __always_inline int
ddos_dt_predict_integer(const __u32 *features)
{
    if (features[7] <= 0xBAEBA907u) {
        if (features[0] <= 0xB924F2C0u) {
            if (features[2] <= 0xBE54C548u) {
                if (features[0] <= 0xB90AE75Eu) {
                    if (features[11] <= 0xBD37959Fu) {
                        if (features[5] <= 0xB8000000u) {
                            if (features[0] <= 0xB89C444Au) {
                                return 0;
                            } else {
                                if (features[11] <= 0xB71B0CA7u) {
                                    return 0;
                                } else {
                                    if (features[10] <= 0xBA3A27AEu) {
                                        return 1;
                                    } else {
                                        return 0;
                                    }
                                }
                            }
                        } else {
                            if (features[9] <= 0xBD908079u) {
                                if (features[13] <= 0xB987C16Du) {
                                    if (features[17] <= 0xBDA41A42u) {
                                        if (features[1] <= 0xBB5C5ABCu) {
                                            if (features[18] <= 0xBC52949Au) {
                                                return 0;
                                            } else {
                                                if (features[18] <= 0xBC529900u) {
                                                    return 1;
                                                } else {
                                                    return 0;
                                                }
                                            }
                                        } else {
                                            if (features[12] <= 0xBB6A0000u) {
                                                if (features[12] <= 0xBB4E0000u) {
                                                    return 0;
                                                } else {
                                                    if (features[5] <= 0xBB804000u) {
                                                        return 0;
                                                    } else {
                                                        if (features[5] <= 0xBBA34000u) {
                                                            return 1;
                                                        } else {
                                                            return 0;
                                                        }
                                                    }
                                                }
                                            } else {
                                                return 0;
                                            }
                                        }
                                    } else {
                                        if (features[12] <= 0xBB6B8000u) {
                                            if (features[12] <= 0xBB650000u) {
                                                return 0;
                                            } else {
                                                if (features[19] <= 0xBE0E38E3u) {
                                                    return 1;
                                                } else {
                                                    if (features[19] <= 0xBE800000u) {
                                                        return 0;
                                                    } else {
                                                        return 1;
                                                    }
                                                }
                                            }
                                        } else {
                                            return 0;
                                        }
                                    }
                                } else {
                                    if (features[17] <= 0xBBB12127u) {
                                        if (features[17] <= 0xBB5A768Au) {
                                            if (features[11] <= 0xBCCF2C84u) {
                                                if (features[9] <= 0xBBB88635u) {
                                                    return 0;
                                                } else {
                                                    if (features[5] <= 0xBBA38000u) {
                                                        if (features[1] <= 0xBB3577E6u) {
                                                            return 1;
                                                        } else {
                                                            if (features[9] <= 0xBC246E04u) {
                                                                return 0;
                                                            } else {
                                                                if (features[5] <= 0xBB7D0000u) {
                                                                    if (features[19] <= 0xB4C2D577u) {
                                                                        return 0;
                                                                    } else {
                                                                        return 1;
                                                                    }
                                                                } else {
                                                                    if (features[9] <= 0xBC878015u) {
                                                                        return 0;
                                                                    } else {
                                                                        if (features[5] <= 0xBB800000u) {
                                                                            return 0;
                                                                        } else {
                                                                            return 1;
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    } else {
                                                        return 0;
                                                    }
                                                }
                                            } else {
                                                if (features[9] <= 0xBD1B8295u) {
                                                    return 1;
                                                } else {
                                                    if (features[11] <= 0xBCCF574Bu) {
                                                        return 1;
                                                    } else {
                                                        return 0;
                                                    }
                                                }
                                            }
                                        } else {
                                            if (features[12] <= 0xBB6E0000u) {
                                                return 1;
                                            } else {
                                                return 0;
                                            }
                                        }
                                    } else {
                                        if (features[12] <= 0xBB730000u) {
                                            if (features[16] <= 0xB456BF95u) {
                                                if (features[10] <= 0xB4719787u) {
                                                    return 1;
                                                } else {
                                                    return 0;
                                                }
                                            } else {
                                                return 0;
                                            }
                                        } else {
                                            return 0;
                                        }
                                    }
                                }
                            } else {
                                return 1;
                            }
                        }
                    } else {
                        if (features[5] <= 0xBB824000u) {
                            if (features[8] <= 0xB9918E00u) {
                                if (features[6] <= 0xB9CB5EBCu) {
                                    return 0;
                                } else {
                                    return 1;
                                }
                            } else {
                                return 0;
                            }
                        } else {
                            return 0;
                        }
                    }
                } else {
                    if (features[9] <= 0xBC16554Fu) {
                        if (features[17] <= 0xBA93E6D1u) {
                            if (features[5] <= 0xB8400000u) {
                                if (features[17] <= 0xB58D1691u) {
                                    if (features[11] <= 0xB70C4CAAu) {
                                        return 0;
                                    } else {
                                        return 1;
                                    }
                                } else {
                                    return 0;
                                }
                            } else {
                                if (features[11] <= 0xBB01028Bu) {
                                    return 0;
                                } else {
                                    if (features[11] <= 0xBB30E519u) {
                                        return 1;
                                    } else {
                                        return 0;
                                    }
                                }
                            }
                        } else {
                            if (features[10] <= 0xB3AA0256u) {
                                if (features[5] <= 0xBB010000u) {
                                    return 0;
                                } else {
                                    return 1;
                                }
                            } else {
                                if (features[17] <= 0xBBE0857Fu) {
                                    if (features[11] <= 0xB519CA88u) {
                                        return 1;
                                    } else {
                                        return 0;
                                    }
                                } else {
                                    return 0;
                                }
                            }
                        }
                    } else {
                        if (features[12] <= 0xBA780000u) {
                            if (features[5] <= 0xBB800000u) {
                                if (features[11] <= 0xBCC0827Au) {
                                    return 0;
                                } else {
                                    return 1;
                                }
                            } else {
                                return 1;
                            }
                        } else {
                            return 0;
                        }
                    }
                }
            } else {
                if (features[4] <= 0xBADB95A3u) {
                    return 1;
                } else {
                    return 0;
                }
            }
        } else {
            if (features[5] <= 0xBB804000u) {
                if (features[9] <= 0xBF0A2222u) {
                    return 0;
                } else {
                    return 1;
                }
            } else {
                if (features[12] <= 0xBB738000u) {
                    if (features[16] <= 0xBE08D11Au) {
                        if (features[19] <= 0xB8E3101Du) {
                            if (features[19] <= 0xB87DACF9u) {
                                if (features[0] <= 0xB9590984u) {
                                    if (features[5] <= 0xBB928000u) {
                                        return 1;
                                    } else {
                                        if (features[1] <= 0xBE6D00A6u) {
                                            return 0;
                                        } else {
                                            return 1;
                                        }
                                    }
                                } else {
                                    return 1;
                                }
                            } else {
                                if (features[19] <= 0xB87DB069u) {
                                    return 0;
                                } else {
                                    if (features[9] <= 0xB9317677u) {
                                        return 1;
                                    } else {
                                        if (features[9] <= 0xB9339CC2u) {
                                            return 0;
                                        } else {
                                            return 1;
                                        }
                                    }
                                }
                            }
                        } else {
                            if (features[11] <= 0xB80D8518u) {
                                if (features[0] <= 0xB9590984u) {
                                    if (features[5] <= 0xBBEBC000u) {
                                        return 1;
                                    } else {
                                        return 0;
                                    }
                                } else {
                                    return 1;
                                }
                            } else {
                                return 0;
                            }
                        }
                    } else {
                        return 0;
                    }
                } else {
                    return 0;
                }
            }
        }
    } else {
        return 0;
    }
}

#endif
